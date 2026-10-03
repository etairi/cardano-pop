---
CIP: 179
Title: On-Chain Surveys and Polls
Category: Metadata
Status: Proposed
Authors:
  - Thomas Lindseth <thomas.lindseth@intersectmbo.org>
  - Ryan Wiley <rian222@gmail.com>
  - Matthieu Pizenberg <matthieu.pizenberg@gmail.com>
Implementors:
  - Civitas Explorer <https://www.civitasexplorer.com/surveys>
Discussions:
  - Original PR: https://github.com/cardano-foundation/CIPs/pull/1107
Created: 2025-10-28
License: CC-BY-4.0
---

<div style="color:blue">

> **Reading guide: proof-of-personhood (PoP) amendment.** This file is the complete text of
> CIP-179 version 5 ([upstream](https://github.com/cardano-foundation/CIPs/tree/master/CIP-0179),
> commit `5af1ccf6392d4631232dd832104ffa4f27b983b7`) together with a proposed amendment that adds
> optional personhood eligibility for Keyholder responses. Every change is in blue: inserted text
> is blue, deleted text would be blue and <del>struck through</del> (this amendment deletes
> nothing), and the heading of every new section, and of every section whose own text changed,
> ends in "(PoP)"; explicit anchors keep the original headings' link targets. One change is
> markup only: the CDDL block is written as an HTML `<pre>` block, with `<` and `>` escaped, so
> that its inserted lines can be coloured; its text is unchanged apart from the blue insertions,
> and a submission to the CIPs repository would restore the fenced block. Renderers that strip
> inline styles, GitHub among them, lose the colours; the rendered page
> [CIP-0179-updated.html](CIP-0179-updated.html) keeps them. `spec_version` stays `5`. The
> amendment is self-contained for verifiers and tools. Its relative links point into the
> repository that accompanies this draft: to the test vectors, which would move into the CIP's
> directory on submission, and to the specification of the reference implementation,
> [docs/SPEC.md](docs/SPEC.md) (version 1.2), which also fixes the credential schema, the
> issuance messages and the circuit that issuers and provers need. Two links of the CIP-179 text
> itself, to `./cip-179-vs-cip-191.md` (in *Method Identifier Registry* and in the rationale
> *Tagged sum types; custom type at tag 0*), are kept as they are: the CIP-0179 directory has no
> such file at the commit above, so both links are broken upstream as well.

</div>

## Abstract<span style="color:blue"> (PoP)<a id="abstract"></a></span>

This proposal defines a standardized transaction metadata format for creating, responding to, and cancelling on-chain surveys and polls under metadata label `17`.

The format supports:

- Batched survey definitions, responses, and cancellations (one or more per transaction).
- Seven question types. Six built-in (single-choice, multi-select, ranking, numeric-range, points-allocation, rating) plus a custom extension type, via a tagged sum type.
- Deterministic response binding using a survey reference `(TxId, index)` pair.
- Survey cancellation by the original creator.
- Public or sealed responses, the latter using timelock encryption (Drand `tlock`) for delayed reveal.
- Optional off-chain content anchors (URI + hash) for bulky presentation text, custom-method schemas, and voter rationales.
- Optional linkage to governance actions of any type via anchor metadata.
- Eligibility expressed as a set of roles; result weighting and aggregation are deliberately out of scope.
- <span style="color:blue">Optional personhood eligibility for Keyholder responses: a survey MAY name the issuers of personhood credentials it accepts (definition key `9`). A zero-knowledge attestation, verified on-chain (normally in the response transaction), then lets at most one Keyholder response per *nullifier* count in a downstream personhood tally. That is one response per person under the survey's Sybil model, the honesty of the accepted issuers and a trustworthy setup of the verifying key ([Accepted deployments](#accepted-deployments)), so that the tally can serve as a Sybil-resistant one-person-one-vote signal.</span>

The standard is general-purpose: it serves governance and non-governance sentiment gathering alike.

## Motivation: Why is this CIP necessary?<span style="color:blue"> (PoP)<a id="motivation-why-is-this-cip-necessary"></a></span>

Formal governance actions are intentionally constrained for protocol safety, leaving many community workflows without a way to collect structured sentiment data, Info Actions in particular. Examples: polling candidate CIPs for hard-fork prioritization, voting on a budget line item, gathering bounded numeric preferences (e.g. initialization values for related parameters), or ranking candidates.

Without a shared on-chain format, these workflows fragment across incompatible off-chain tools. This CIP provides a common metadata interface that wallets, explorers, governance dashboards, and indexers can implement consistently.

<span style="color:blue">Some of these workflows want each person to count once, for example a one-person-one-vote signal collected alongside the stake-weighted vote on an Info Action. Counting Keyholder responses cannot provide that: anyone can create any number of payment keys, so the count is of keys, not people. This CIP therefore also lets a survey name the issuers of personhood credentials it accepts. A respondent then proves in zero knowledge, verified on-chain, that their response key is backed by such a credential, without revealing who they are. The personhood tally counts at most one response per *nullifier* in each survey, a value derived from the survey and the credential holder's secret key. That is one response per person if the verifying key comes from a trustworthy setup and the accepted issuers certify one such key per person and validate their applicants honestly.</span>

## Specification

### Overview<span style="color:blue"> (PoP)<a id="overview"></a></span>

This CIP reserves metadata label `17` for three payload types: survey definitions (tag `0`), survey responses (tag `1`), and survey cancellations (tag `2`). A transaction MUST include at most one label `17` payload, containing exactly one of the three types. Label `17` metadata is a standalone mechanism; no governance action is required.

A survey is identified by a `survey_ref`: the pair `(tx_id, survey_index)`, where `tx_id` is the transaction carrying the definitions payload and `survey_index` is the definition's position in that payload's array. It’s the same `(TxId, index)` convention as UTxOs (`transaction_input`) and governance actions (`gov_action_id`).

<span style="color:blue">Tools MUST ignore label `17` payloads carried by transactions included with `is_valid = false` (those listed in the block's `invalid_transactions`), and likewise the personhood attestations in such transactions ([Personhood eligibility (Keyholder role)](#personhood-eligibility-keyholder-role)). A transaction included this way failed phase-2 (script) validation: only its collateral takes effect, but its metadata stays in the block. cardano-db-sync does not record the metadata of these transactions, so indexers built on it already omit them; tools that read blocks directly (chain-sync) MUST filter them out. The rule applies to every payload type and every credential-proof mechanism. A tool whose data source does not state whether a transaction is valid MUST NOT assume that it is: it leaves the transaction out and reports its result as incomplete. Label `17` metadata that a tool takes from an indexer rather than from the block is used only if it is the transaction's own, that is, if the auxiliary data rebuilt from it hashes to the transaction body's `auxiliary_data_hash`; otherwise the tool leaves it out and reports its result as incomplete. An indexer can then withhold a payload but not alter one.</span>

### Encoding Conventions

- **Integers everywhere.** Map keys and enumeration values are integers, matching the ledger's CBOR conventions.
- **Maps on top, tagged arrays below.** The two top-level records, `survey_definition` and `survey_response`, are integer-keyed CBOR maps (the Conway `transaction_body` pattern): future optional fields can be added at new keys without renumbering, and decoders SHOULD ignore unrecognized keys (reserved for future versions). The discriminated unions below them (`survey_question`, `answer_item`, and nested structures) stay tagged positional arrays. They evolve by adding new tags, not new fields, so a map would only bloat them.
- **Deterministic maps.** Encoders MUST emit these maps with integer keys in ascending numeric order and no duplicates (RFC 8949 §4.2), keeping any hashing, equality, or deduplication over payloads unambiguous.
- **Chunked text.** Fields that may exceed Cardano's 64-byte metadata text limit are either a single `bounded_text` (when it fits) or an array of ≤64-byte strings concatenated to reconstruct the value, as in CIP-20. Implementations MUST accept both forms.
- **Raw bytes.** Transaction IDs and hashes are `bytes .size 32`, half the cost of hex-encoded text.
- **Off-chain anchors.** Bulky human-readable text MAY move off-chain behind a `content_anchor` (URI + `blake2b-256` hash); see [External Survey Definitions](#external-survey-definitions).
- **Naming.** Field names are documentation only. On the wire, fields are identified by position or integer key. On-chain names use `snake_case` (matching the Conway CDDL); off-chain JSON keys use `camelCase`.

### CDDL Schema<span style="color:blue"> (PoP)<a id="cddl-schema"></a></span>

<pre><code class="language-cddl">; CIP-179 On-chain Surveys and Polls (version 5)

; ---------- Primitives ----------

pos_uint = uint .gt 0
tx_id = bytes .size 32
blake2b_256 = bytes .size 32
drand_chain_hash = bytes .size 32     ; Drand chain hash for tlock
bounded_text = text .size (0..64)     ; Cardano metadata text limit
chunked_text = bounded_text / [+ bounded_text]  ; single string or chunked array
survey_ref = [tx_id, uint .size 2]    ; (TxId, index in definitions array)

; Boolean flag encoded as a uint: 1 = true, 0 = false. Cardano's
; transaction_metadatum subset has no boolean type (see below), so flags use a
; uint. As an OPTIONAL trailing field, the value is omitted entirely when false;
; an explicit 0 MUST also be accepted and treated as false.
flag = uint .le 1

; A reference to off-chain content, tamper-evident via its hash. Used for:
; external survey presentation text, custom-method schemas, and voter rationales.
content_anchor = [
  chunked_text,   ; URI (e.g. ipfs://..., https://...)
  blake2b_256     ; blake2b-256 of the raw bytes at that URI
]

; Standard Cardano transaction metadatum.
transaction_metadatum =
    { * transaction_metadatum =&gt; transaction_metadatum }
  / [ * transaction_metadatum ]
  / int
  / bytes .size (0..64)
  / bounded_text

; ---------- Types reused from Conway ledger CDDL ----------
; Included for reference; authoritative definitions are in the ledger spec.

hash28 = bytes .size 28
addr_keyhash = hash28
script_hash = hash28

; A Cardano credential: key-based (tag 0) or script-based (tag 1).
credential = [0, addr_keyhash // 1, script_hash]

; ---------- Top-level payload under metadata label 17 ----------

cip_179_payload = [0, [+ survey_definition]]
                / [1, [+ survey_response]]
                / [2, [+ survey_cancellation]]

; ---------- Survey definition ----------

; Integer-keyed deterministic map; unknown keys reserved for future versions
; (see Encoding Conventions).
survey_definition = {
  0 =&gt; uint,                   ; spec_version (this document = 5)
  1 =&gt; credential,             ; owner (for cancellation authorization)
  2 =&gt; chunked_text,           ; title (MAY be empty in external-content mode)
  3 =&gt; chunked_text,           ; description (MAY be empty in external-content mode)
  4 =&gt; eligible_roles,         ; roles permitted to respond
  5 =&gt; uint,                   ; end_epoch (inclusive cutoff)
  6 =&gt; submission_mode,        ; how responses are submitted
  7 =&gt; [+ survey_question],    ; questions (at least one)
  ? 8 =&gt; content_anchor<span style="color:blue">,</span>        ; OPTIONAL external presentation document
<span style="color:blue">  ? 9 =&gt; personhood_policy     ; OPTIONAL personhood policy (PoP; meaningful only with role 4)</span>
}
<span style="color:blue"></span>
<span style="color:blue">; ---------- Personhood policy (PoP amendment) ----------</span>
<span style="color:blue"></span>
<span style="color:blue">; OPTIONAL survey_definition key 9: the root of trust for the personhood tally of</span>
<span style="color:blue">; Keyholder (role 4) responses; no effect unless eligible_roles contains 4.</span>
<span style="color:blue">; See "Personhood eligibility (Keyholder role)".</span>
<span style="color:blue">; Tools check the three hashes before using the policy ("Accepted deployments").</span>
<span style="color:blue">personhood_policy = [</span>
<span style="color:blue">  script_hash,      ; verifier: attestation verifier script; its reward account</span>
<span style="color:blue">                    ;   carries the attestations (withdrawal redeemers)</span>
<span style="color:blue">  blake2b_256,      ; circuit_id of the Groth16 verifying key the verifier embeds</span>
<span style="color:blue">  [+ issuer_ref],   ; accepted issuers, all under one registry policy id</span>
<span style="color:blue">  sybil_model</span>
<span style="color:blue">]</span>
<span style="color:blue"></span>
<span style="color:blue">; An entry of the issuer registry: the UTxO holding this NFT carries the</span>
<span style="color:blue">; issuer's public parameters in its inline datum. Survey creators SHOULD list</span>
<span style="color:blue">; only entries that their issuer has authorized (see "Issuer registry").</span>
<span style="color:blue">issuer_ref = [</span>
<span style="color:blue">  script_hash,      ; registry policy id (= issuer registry script hash)</span>
<span style="color:blue">  bytes .size 32    ; registry NFT asset name</span>
<span style="color:blue">]</span>
<span style="color:blue"></span>
<span style="color:blue">; Assumption under which one nullifier stands for one person:</span>
<span style="color:blue">;   0 = the accepted issuers jointly certify at most one PRF key per person:</span>
<span style="color:blue">;       every credential a person holds from them, renewals included, carries</span>
<span style="color:blue">;       the same PRF key (see "Sybil model 0 and issuers").</span>
<span style="color:blue">; Other values are reserved.</span>
<span style="color:blue">sybil_model = uint</span>

; ---------- Eligible roles ----------

; A role declares eligibility (which credential type may respond) and hints to
; UIs which key to present. It is NOT a weighting directive (see "Weighting and
; Aggregation (out of scope)").
;   0 = DRep
;   1 = SPO
;   2 = CC
;   3 = Stakeholder
;   4 = Keyholder      (control of a payment/spending credential)
role = 0 / 1 / 2 / 3 / 4

; Roles permitted to respond. Non-empty; entries SHOULD be unique.
eligible_roles = [+ role]

; ---------- Submission mode (tagged sum type) ----------

submission_mode = public_submission_mode / sealed_submission_mode

; Tag 0: Public. Responses carry plaintext answer items.
public_submission_mode = [0]

; Tag 1: Sealed. Responses carry a timelock-encrypted (Drand `tlock`) ciphertext
;   instead of plaintext answers. Answers are encrypted at submission and become
;   decryptable by anyone once `round` publishes on the pinned Drand chain. No
;   one, not even the survey owner, can open them earlier. This is delayed reveal,
;   not permanent secrecy. `padding_size` is the minimum plaintext byte length
;   each response is padded to before encryption.
sealed_submission_mode = [1, drand_chain_hash, pos_uint, pos_uint]
                      ;   chain_hash        round     padding_size

; ---------- Question types (tagged sum type) ----------

survey_question = custom_question
                / single_choice_question
                / multi_select_question
                / ranking_question
                / numeric_range_question
                / points_allocation_question
                / rating_question

; Tag 0 is reserved for the custom (extension) type, so new built-in types are
; appended at higher tags without ever disturbing it.
;
; Every question ends with an OPTIONAL `required` flag (a uint `flag`, default
; false): when 1, a response MUST NOT omit the question. Omission of a
; non-required question means abstain (see "Abstain semantics").

; Tag 0: Custom method. Answer format defined by the schema at the anchor.
custom_question = [0, chunked_text, content_anchor, ? flag]

; Tag 1: Single-choice. Exactly one option selected.
single_choice_question = [1, chunked_text, options_or_count, ? flag]

; Tag 2: Multi-select. Between min_selections and max_selections options.
;   0 &lt;= min_selections &lt;= max_selections &lt;= number_of_options.
;   min_selections may be 0: a present, empty selection is a valid answer
;   ("none selected"), distinct from omitting the question (abstain).
multi_select_question = [2, chunked_text, options_or_count, uint, pos_uint, ? flag]
                     ;   tag  prompt        opts/count       min_sel  max_sel

; Tag 3: Ranking. Between min_ranked and max_ranked options, preference order.
;   1 &lt;= min_ranked &lt;= max_ranked &lt;= number_of_options.
ranking_question = [3, chunked_text, options_or_count, pos_uint, pos_uint, ? flag]
                ;   tag  prompt        opts/count      min_ranked max_ranked

; Tag 4: Numeric-range. Answer is an integer satisfying the constraints.
numeric_range_question = [4, chunked_text, numeric_constraints, ? flag]

; Tag 5: Points-allocation. Distribute exactly `budget` points across options.
points_allocation_question = [5, chunked_text, options_or_count, pos_uint, ? flag]
                          ;   tag  prompt        opts/count       budget

; Tag 6: Rating. Rate options on the scale given by rating_scale.
;   require_all (mandatory flag): 1 = a present answer MUST rate every option;
;   0 = a subset is allowed. Fixed so the optional `required` stays decodable.
rating_question = [6, chunked_text, options_or_count, rating_scale, flag, ? flag]
                ;   tag  prompt        opts/count      rating_scale  require_all  required

; ---------- Rating scale ----------

; Numeric grid (array of ints), ordered worst-to-best label list (array of
; text), or, in external-content mode, a level count (bare uint &gt;= 2); the
; three CBOR shapes are distinct. See "Rating (tag 6)".
rating_scale = numeric_constraints / options_or_count

; ---------- Numeric constraints ----------

numeric_constraints = [
  int,              ; min_value
  int,              ; max_value (&gt;= min_value)
  ? pos_uint        ; step (optional, must be &gt; 0)
]

; ---------- Options ----------

; Inline labels (&gt;= 2) or, in external-content mode (survey_definition carries
; a content_anchor), an option count (&gt;= 2). The CBOR shapes are distinct.
options          = [2* bounded_text]
option_count     = uint .ge 2
options_or_count = options / option_count

; ---------- Survey response ----------

; Integer-keyed deterministic map, like survey_definition; future optional
; fields (e.g. the deferred CIP-8 proof's signature material) get new keys.
; spec_version lets a response be decoded (answer encoding, public-vs-sealed
; shape) without first resolving the survey.
survey_response = {
  0 =&gt; uint,                   ; spec_version (this document = 5)
  1 =&gt; survey_ref,             ; reference to the survey definition
  2 =&gt; role,                   ; claimed responder role
  3 =&gt; credential,             ; responder's credential
  4 =&gt; response_answers,       ; answers (an omitted question = abstain)
  ? 5 =&gt; content_anchor        ; OPTIONAL voter rationale
}

; Response answers depend on the referenced survey's submission_mode:
;   - Public: an array of plaintext answer items.
;   - Sealed: a raw, de-armored tlock ciphertext (chunked bytes; NOT AGE/PEM
;     "armored" text), opaque until the survey's round publishes. Its plaintext is
;     the canonical CBOR of [+ answer_item], right-padded to padding_size.
;     Distinguished from the public form by shape (bytes vs. array). See "Sealed
;     responses".
response_answers = [+ answer_item] / chunked_bytes

; Chunked byte blob: payloads exceeding the 64-byte metadata limit are split
; into an array of &lt;=64-byte byte strings, concatenated to reconstruct.
chunked_bytes = (bytes .size (0..64)) / [+ bytes .size (0..64)]

; ---------- Answer types (tag matches question type) ----------

answer_item = custom_answer
            / single_choice_answer
            / multi_select_answer
            / ranking_answer
            / numeric_answer
            / points_allocation_answer
            / rating_answer

; In all answer variants, the second element is the question index
; (position in the survey_definition's questions array).

; Tag 0: Custom answer.
custom_answer = [0, uint, transaction_metadatum]

; Tag 1: Single-choice answer. Exactly 1 selected option index.
single_choice_answer = [1, uint, uint]

; Tag 2: Multi-select answer. min_selections..max_selections unique, valid
;   option indices. MAY be empty when min_selections is 0 ("none selected").
multi_select_answer = [2, uint, [* uint]]

; Tag 3: Ranking answer. min_ranked..max_ranked unique, valid option indices,
;   most preferred first.
ranking_answer = [3, uint, [+ uint]]

; Tag 4: Numeric-range answer.
numeric_answer = [4, uint, int]

; Tag 5: Points-allocation answer. (option_index, points) pairs.
;   points &gt;= 0; option indices unique; unlisted options receive 0;
;   sum of points MUST equal `budget`.
points_allocation_answer = [5, uint, [+ [uint, uint]]]

; Tag 6: Rating answer. (option_index, rating) pairs.
;   rating MUST satisfy the rating scale; option indices unique.
rating_answer = [6, uint, [+ [uint, int]]]

; ---------- Survey cancellation ----------

; Cancels a previously published survey. The cancellation transaction MUST
; prove ownership of the survey definition's owner credential.
survey_cancellation = survey_ref
</code></pre>

### Method Identifier Registry

Built-in question types are identified on-chain solely by their integer tag. For interoperability with tools and standards that name methods with strings/URNs, each tag has a documented URN alias. **These URNs never appear in metadata**. They are a documentation/registry cross-walk, suitable for mirroring into the CIP-10 registry. The one place a URN legitimately appears in data is the `custom` type's `content_anchor` URI, which MAY name an external method schema.

| Tag | CIP-179 type | Interop URN |
|:----|:-------------|:------------|
| 0 | Custom | (per-method, via the anchor URI) |
| 1 | Single-choice | `urn:cardano:poll-method:single-choice:v2` |
| 2 | Multi-select | `urn:cardano:poll-method:multi-select:v2` |
| 3 | Ranking | `urn:cardano:poll-method:ranking:v1` |
| 4 | Numeric-range | `urn:cardano:poll-method:numeric-range:v2` |
| 5 | Points-allocation | `urn:cardano:poll-method:points-allocation:v1` |
| 6 | Rating | `urn:cardano:poll-method:rating:v1` |

**URN versioning.** The suffix versions a method's _semantic contract_, not this CIP's document version, and bumps only on incompatible answer-semantics changes. `single-choice`, `multi-select`, and `numeric-range` are at `:v2` because their `:v1` (CIP-179 v1's string-based encoding) is materially redefined here (CBOR-first encoding, abstain-by-omission, meaningful empty multi-select). The other three begin at `:v1` as first definitions under this namespace. The correspondence with CIP-0191? (Ekklesia) method names, which reference the `:v1` URNs, is tabulated in [CIP-179 vs CIP-0191?](./cip-179-vs-cip-191.md).

### Survey Definition<span style="color:blue"> (PoP)<a id="survey-definition"></a></span>

A survey definition is an integer-keyed CBOR map (deterministically encoded; see [Encoding Conventions](#encoding-conventions)). Keys 0–7 are mandatory, key 8 optional<span style="color:blue">, key 9 optional</span>:

| Key | Type | Description |
|:----|:-----|:------------|
| 0 | uint | Schema version. This document defines version `5`. |
| 1 | credential | Survey owner; authorizes cancellation. |
| 2 | chunked_text | Survey title. MAY be empty in external-content mode. |
| 3 | chunked_text | Survey context or rationale. MAY be empty in external-content mode. |
| 4 | eligible_roles | Non-empty set of roles permitted to respond. |
| 5 | uint | `end_epoch`: inclusive cutoff for response validity and tally snapshot reference. |
| 6 | submission_mode | `[0]` public, or `[1, chain_hash, round, padding_size]` sealed (timelock). |
| 7 | array | Survey questions (at least one). |
| 8 | content_anchor | OPTIONAL external presentation document; its presence signals external-content mode. |
| <span style="color:blue">9</span> | <span style="color:blue">personhood_policy</span> | <span style="color:blue">OPTIONAL `[verifier, circuit_id, [+ issuer_ref], sybil_model]`: the issuers of personhood credentials accepted by the personhood tally of Keyholder responses. Meaningful only if `eligible_roles` contains `4`; see [Personhood eligibility (Keyholder role)](#personhood-eligibility-keyholder-role).</span> |

The definition transaction MUST prove ownership of the `owner` credential: key-based via `required_signers`, native-script via script satisfaction (mechanism A of [Credential proof](#credential-proof); mechanism B applies only to responses). A Plutus-script `owner` therefore has no proof path, so owners SHOULD use key-based or native-script credentials.

### Question Types

Every question is a tagged array: type tag, then a `chunked_text` prompt, then type-specific fields, then an OPTIONAL trailing `required` flag (a uint `flag`; default `false`; when `1`, a response MUST NOT omit the question; see [Abstain semantics](#abstain-semantics)). Cardano's `transaction_metadatum` subset has no boolean type, so the flag is a uint (`1` = true); it is omitted entirely when false, and an explicit `0` MUST be accepted as false.

Option-bearing questions (all but custom and numeric-range) carry an `options_or_count`: an inline array of at least 2 `bounded_text` labels, or, in external-content mode, a `uint >= 2` option count with labels supplied by the external document.

#### Custom (tag 0)

```
[0, question_prompt, content_anchor, ?required]
```

- `content_anchor`: `[method_schema_uri, method_schema_hash]`, the `blake2b-256` of the raw bytes at the URI.
- Response: a `transaction_metadatum`, interpreted per the referenced schema.

#### Single-choice (tag 1)

```
[1, question_prompt, options_or_count, ?required]
```

- Response: exactly one valid option index.

#### Multi-select (tag 2)

```
[2, question_prompt, options_or_count, min_selections, max_selections, ?required]
```

- `0 <= min_selections <= max_selections <= number_of_options`, `max_selections >= 1`.
- Response: between `min_selections` and `max_selections` unique, valid option indices.
- When `min_selections = 0`, a **present but empty** selection (`[2, q_idx, []]`) is a valid answer meaning "none selected" (e.g. "which of these do you deem acceptable?" — none). It is distinct from omitting the question (abstain). When `min_selections >= 1`, the only way to not answer is to omit the question.

#### Ranking (tag 3)

```
[3, question_prompt, options_or_count, min_ranked, max_ranked, ?required]
```

- `1 <= min_ranked <= max_ranked <= number_of_options`.
- Response: between `min_ranked` and `max_ranked` unique, valid option indices, most preferred first.

#### Numeric-range (tag 4)

```
[4, question_prompt, [min_value, max_value, ?step], ?required]
```

- `min_value <= max_value`; optional `step` is a positive integer.
- Response: an integer in range; when `step` is present, `(value - min_value) mod step == 0`.

#### Points-allocation (tag 5)

```
[5, question_prompt, options_or_count, budget, ?required]
```

- `budget`: positive integer, the total points to distribute.
- Response: `(option_index, points)` pairs with `points >= 0`, option indices unique and valid, points summing exactly to `budget`. Unlisted options receive `0`.

#### Rating (tag 6)

```
[6, question_prompt, options_or_count, rating_scale, require_all, ?required]
```

- `rating_scale` is either a `numeric_constraints` grid `[min_rating, max_rating, ?step]` presented as numbers (e.g. a 1–5 Likert scale), or an ordered list of at least 2 level labels from worst to best (e.g. `["bad", "average", "good"]`) presented as text. In external-content mode the labels MAY be a level count (`uint >= 2`).
- The rating in a response is always an integer, a value on the grid, or the 0-based label index (`0 = "bad"`), keeping tallies numeric regardless of presentation.
- `require_all` (mandatory `flag`, before the optional `required`): with `0` a present answer MAY rate any non-empty subset; with `1` a present answer MUST rate every option (one pair per option, indices unique and in range) or the whole response is invalid.
- Response: `(option_index, rating)` pairs, each rating valid for the scale, option indices unique and valid. Omitting the question is an abstain either way (subject to `required`).

### Abstain semantics

A response MAY answer a subset of questions; **a question with no answer item counts as an abstain on that question** within that response. Abstention is thus the default, costs zero bytes, and needs no dedicated encoding.

- Each question is tallied independently; tools SHOULD report abstain counts alongside per-option tallies.
- A respondent who never submits any response is a non-participant, not an abstainer.
- A response omitting a `required = true` question is invalid as a whole and MUST NOT be tallied.
- Authors who want abstain as a _selectable, counted_ option MAY add an explicit "Abstain" label to an option-based question.
- Omission (abstain) differs from a present, empty multi-select answer ("none selected", valid when `min_selections = 0`), which is a deliberate, tallied answer.

### Survey Response

A survey response is an integer-keyed CBOR map (deterministically encoded; see [Encoding Conventions](#encoding-conventions)). Keys 0–4 are mandatory, key 5 optional:

| Key | Type | Description |
|:----|:-----|:------------|
| 0 | uint | Schema version; MUST match the referenced survey's. Lets a response be decoded (answer encoding, public-vs-sealed shape) without resolving the survey. |
| 1 | survey_ref | `[tx_id, survey_index]` of the survey. MUST NOT reference the response's own transaction. |
| 2 | role | Claimed responder role (integer). |
| 3 | credential | Responder's credential: `[0, addr_keyhash]` or `[1, script_hash]`. |
| 4 | response_answers | Plaintext answer items (public survey), or a chunked-bytes tlock ciphertext (sealed survey). |
| 5 | content_anchor | OPTIONAL voter rationale: an off-chain document explaining the choices, tamper-evident via its hash, mirroring governance rationale conventions (CIP-100 / CIP-108). Purely informational; no effect on validation or tallies. |

Question indices in the answers array MUST be unique, and each answer's type tag MUST match the referenced question's tag. Omitted questions are abstains ([Abstain semantics](#abstain-semantics)).

Multiple responses MAY be batched in one transaction; each is validated independently.

### Sealed responses

When the referenced survey's `submission_mode` is sealed, a response's `response_answers` (key 4) is a `chunked_bytes` tlock ciphertext, not a plaintext answer array. Its serialization is normative so any conformant tool can decode it after reveal:

- **Plaintext**: the canonical CBOR encoding of the same `[+ answer_item]` array a public response carries (never JSON), right-zero-padded to the survey's `padding_size`.
- **Ciphertext**: the **raw, de-armored** tlock bytes — never the AGE/PEM "armored" (`-----BEGIN AGE ENCRYPTED FILE-----`) base64 wrapper.
- **Decoding**: after the `round` publishes, decrypt and read the **first** CBOR item, ignoring the trailing padding. Do **not** strip trailing `0x00` bytes — a trailing CBOR integer `0` is the same byte.

### Survey Cancellation

A cancellation payload contains one or more `survey_ref` values. Each MUST resolve to a previously published survey definition, and the cancellation transaction MUST prove ownership of that definition's `owner` credential (same rules as for definition transactions). A cancellation submitted after the survey's `end_epoch` is invalid.

A cancelled survey is inactive as a whole: tooling MUST NOT tally any of its responses. The definition data remains on-chain; cancellation only signals that the survey should not be used.

### External Survey Definitions

In large surveys most bytes are human-readable text. A definition carrying a `content_anchor` (key 8, "external-content mode") MAY move that text off-chain:

- `title`, `description`, and question prompts MAY be empty strings.
- Option-bearing questions MAY use the `option_count` form instead of inline labels.
- Everything validation-relevant, question count, type tags, all constraints, `eligible_roles`, `end_epoch`, `owner`, `submission_mode`, stays on-chain.

The anchored document supplies the missing presentation text: at minimum a title, description, and, per question in definition order, a prompt and option labels in option-index order. Its `blake2b-256` hash MUST equal the anchor hash (tamper-evidence).

For generic web rendering, publishers SHOULD use the JSON profile below (schema: `schemas/external-survey-presentation.schema.json`). Tools SHOULD ignore unrecognized fields.

```json
{
  "specVersion": 5,
  "kind": "cardano-survey-presentation",
  "title": "Dijkstra budget allocation",
  "description": "Allocate priority points across proposed work streams.",
  "questions": [
    {
      "prompt": "Allocate 100 points across these work streams.",
      "options": [
        "Ledger simplification",
        "Governance UX",
        "Committee tooling",
        "Developer experience"
      ]
    }
  ]
}
```

The `questions` array is in survey-definition order. `options`, when present, is in option-index order. Rating questions whose on-chain `rating_scale` is a level count SHOULD use `ratingLabels` in rating-index order.

Because answers reference option _indices_ and every constraint is on-chain, responses are validated and tallied entirely from on-chain data; if the off-chain document is unavailable, only labels cannot be rendered. The on-chain structure is never replaced by a bare reference, so a survey is never uninterpretable for protocol purposes.

### Responder Identity and Deduplication

Identity verification uses Cardano's existing transaction-level mechanisms: the response names its `credential`, and the transaction proves control of it.

#### Credential proof

Control of the response `credential` MUST be proven by **at least one** of two alternative mechanisms:

**Mechanism A: `required_signers` (standalone or linked):**

- **Key-based** `[0, addr_keyhash]`: the `addr_keyhash` MUST be in the transaction body's `required_signers` (field 14); the ledger enforces the corresponding signature witness.
- **Native-script** `[1, script_hash]`: tooling MUST resolve the script (via chain indexing) and verify the transaction's `required_signers` satisfy it.
- **Plutus-script** `[1, script_hash]`: not provable this way, a Plutus script needs a redeemer, and metadata has no redeemer tag.

**Mechanism B: governance-vote binding (governance-linked surveys only):** the transaction carries a `voting_procedures` entry whose voter credential equals the response `credential` and votes on one of the survey's linked actions. The ledger already enforced that voter's witness (key witness, native-script satisfaction, or Plutus redeemer evaluation) when accepting the vote, so the binding **is** the credential proof on its own. The credential need not also appear in `required_signers`. B is the _only_ mechanism for Plutus-script credentials ([Plutus script credentials](#plutus-script-credentials)); for the rest it is optional, additionally tying the response to an on-chain governance vote. B's cross-checks are in [Linked survey response rules](#linked-survey-response-rules).

#### Role validation<span style="color:blue"> (PoP)<a id="role-validation"></a></span>

The claimed role MUST be validated against ledger state; tools MUST NOT trust unvalidated role claims.

| Role | Ledger requirement |
|:-----|:-------------------|
| DRep (0) | Registered DRep credential. |
| SPO (1) | Cold credential of a registered pool operator. |
| CC (2) | Hot credential of an active Constitutional Committee member. |
| Stakeholder (3) | Stake credential with delegated stake. |
| Keyholder (4) | Payment/spending credential. Further eligibility (e.g. NFT ownership) is enforced off-chain.<span style="color:blue"> With a personhood policy (key `9`), the personhood tally also requires a personhood attestation for the credential, verified on-chain ([Personhood eligibility (Keyholder role)](#personhood-eligibility-keyholder-role)).</span> |

A signer MAY submit separate responses for different roles, provided each role claim independently passes validation.

> **SPO via calidus (open).** Letting SPOs prove the SPO role with a CIP-151 calidus hot key instead of the cold credential likely depends on the CIP-8 proof design pass ([Limitations and Future Extensions](#limitations-and-future-extensions)). Until then, the cold-credential path is the defined one.

#### Validation phases<span style="color:blue"> (PoP)<a id="validation-phases"></a></span>

1. **Response time**: at inclusion, verify credential proof and role membership.
2. **Tally time**: at the `end_epoch` snapshot, re-verify role membership and credential eligibility.

Only responses passing both phases are tallied.

<span style="color:blue">For a survey with a personhood policy (key `9`), the personhood tally also needs the Keyholder credential to be an eligible key, which is determined at tally time from the attestations that follow the survey's definition, up to `end_epoch` ([Personhood eligibility (Keyholder role)](#personhood-eligibility-keyholder-role)). Once a tool has accepted the policy's deployment ([Accepted deployments](#accepted-deployments)), every attestation in a transaction included with `is_valid = true` was verified by the ledger against a registry entry that the registry keeps well formed, so tools need not re-verify proofs or registry entries.</span>

#### Deduplication<span style="color:blue"> (PoP)<a id="deduplication"></a></span>

The identity tuple is `(survey_ref, role, credential)`. When multiple responses from one tuple pass both phases, the latest valid response wins, replacing the prior response in full. "Latest" follows chain order `(slot, tx_index_in_block, response_index)`, where `response_index` is the position in the payload's responses array.<span style="color:blue"> In the personhood tally of a survey with a personhood policy, at most one Keyholder response per nullifier counts ([Personhood eligibility (Keyholder role)](#personhood-eligibility-keyholder-role)).</span>

<div style="color:blue">

#### Personhood eligibility (Keyholder role) (PoP)<a id="personhood-eligibility-keyholder-role"></a>

A survey MAY carry a *personhood policy* (definition key `9`). The policy changes neither who may respond nor how responses are validated: a person responds as an ordinary Keyholder (role `4`) with a payment key of their choice, a fresh one per survey being RECOMMENDED, and proves control of it by mechanism A ([Credential proof](#credential-proof)). What the policy adds is a downstream *personhood tally*: a Keyholder response counts in it only if its key is attested by the holder of a personhood credential from an accepted issuer, and each *nullifier*, a value derived from the survey and the secret PRF key of the credential holder, contributes at most one counted response per survey. Under the policy's Sybil model, that is at most one counted response per person. Key `9` is meaningful only if `eligible_roles` contains `4`; otherwise it has no effect. Responses of other roles are unaffected.

The construction is the proof-of-personhood framework of [CGLMPS26] in the general-purpose SNARK instantiation of its implementation [zkbk]: Groth16 [Gro16] over BLS12-381, Schnorr signatures over the Jubjub curve, a Pedersen-hash Merkle tree committing to the credential attributes, and the pseudorandom function (PRF) `PRF_K(B) = x([K]·B)` on Jubjub. A response with an attestation is the paper's issuance of a verifiable relationship credential in a context ([CGLMPS26] §7.2, Fig. 3): the context is the survey, the statement is "my response key for this survey is `kh`", and the *nullifier* plays the part of the context-specific key. Its PRF input is the context alone, as in the language `L_VRC` of [CGLMPS26] §7.2.2; step 4 of `IssueVRC` in Fig. 3 also includes the issuer key ([SPEC] §1.1). This section fixes every value that verifiers and tools compute and the rules that issuers follow. Issuers and provers also need the credential schema, the issuance messages and the circuit: the circuit is the one whose verifying key `circuit_id` names, and the reference implementation specifies all three in [SPEC] §3 and §5. Below, `‖` is concatenation, `BEk(n)` and `LEk(n)` are the `k`-byte big- and little-endian encodings of an integer `n`, `int_le(b)` is the integer whose little-endian encoding is `b`, `blake2b_224` and `blake2b_256` are BLAKE2b with 28- and 32-byte digests, `blake2s_256` is BLAKE2s with a 32-byte digest [RFC 7693], and quoted strings stand for their ASCII bytes.

##### Personhood policy (key 9) (PoP)<a id="personhood-policy-key-9"></a>

```
personhood_policy = [ verifier, circuit_id, [+ issuer_ref], sybil_model ]
issuer_ref        = [ registry_policy_id, registry_asset_name ]
```

- `verifier`: the hash of the attestation verifier, a Plutus V3 script parameterized by the issuer registry's policy id and by a Groth16 verifying key. The script's hash, used as a stake credential, has a registered reward account, and attestations travel in the redeemers of withdrawals from that account. A hash does not show what the script checks; tools accept it only as described in [Accepted deployments](#accepted-deployments).
- `circuit_id`: `blake2b_256(α ‖ β ‖ γ ‖ δ ‖ BE2(n) ‖ IC₀ ‖ … ‖ IC_n)` over the compressed points of a Groth16 verifying key, with `n = 8` the number of public inputs. It names the verifying key, and with it the circuit and the trusted setup, that the survey accepts. The `verifier` must embed exactly this key ([Accepted deployments](#accepted-deployments)).
- `issuer_ref`: an entry of the issuer registry ([Issuer registry](#issuer-registry)), named by its NFT's policy id and asset name. All entries of a policy name the same registry policy id, the one the verifier is parameterized with. An `issuer_ref` names an entry, not an issuer key: anyone can register an entry that carries an issuer's key, so survey creators SHOULD list only entries that their issuer has authorized ([Issuer registry](#issuer-registry)).
- `sybil_model`: the assumption under which one nullifier stands for one person. `0` means that the accepted issuers jointly certify at most one PRF key per person: every personhood credential a person holds from the accepted issuers, including renewals and credentials under a rotated issuer key, carries the same PRF key `K` ([Sybil model 0 and issuers](#sybil-model-0-and-issuers)). Other values are reserved; a tool that does not recognize the value MUST NOT present the result as a one-per-person tally.

##### What an attestation proves (PoP)<a id="what-an-attestation-proves"></a>

Let `S = (survey_tx_id, survey_index)` be a survey reference, `kh` a 28-byte payment key hash, `today` a day number, and `ipk` and `H(ipk)` the issuer key and PRF base stored in an accepted registry entry. An attestation is a Groth16 proof that its author knows a personhood credential (PHC), and the keys it certifies, such that:

1. the issuer signed the credential: a Schnorr signature on the commitment to its attributes, under the point of the prime-order subgroup whose x-coordinate is `ipk.x`, which is `ipk` itself when `ipk` lies in that subgroup (the circuit takes only `ipk.x`; [Issuer registry](#issuer-registry) covers the other keys that the registry accepts);
2. the credential's pseudonym attribute equals `x([K]·H(ipk))` for a PRF key `K` known to the author (the issuer-specific pseudonym of [CGLMPS26] Fig. 3, certified at issuance);
3. the holder key certified in the credential signed `statement`, which binds `kh` to `S`;
4. `nullifier = x([K]·H(ctx))`, where `ctx` is derived from `S`;
5. the credential's attributes satisfy `adult_since ≤ today ≤ expiry` (day numbers).

The proof reveals nothing else: not the credential or its other attributes, not the holder's keys, not the issuer-specific pseudonym. Its public inputs are, in this order, `ipk.x`, `statement`, `nullifier`, `H(ipk).x`, `H(ipk).y`, `H(ctx).x`, `H(ctx).y`, `today`, all of them integers in `[0, q)`. The constants are those of BLS12-381 and of the Jubjub curve `a·x² + y² = 1 + d·x²·y²` over `F_q`, with `a = −1`:

```
; the BLS12-381 scalar field, which is the Jubjub base field F_q
q = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001
; the Jubjub coefficient d = −10240/10241 mod q
d = 0x2a9318e74bfa2b48f5fd9207e6bd7fd4292d7f6d37579d2601065fd6d6343eb1
; the order of the prime-order subgroup (cofactor 8)
ℓ = 0x0e7db4ea6533afa906673b0101343b00a6682093ccc81082d0970e5ed6f72cb7
; a quadratic non-residue mod q
g = 7
; the generator of the subgroup of order ℓ used by arkworks and zkbk
G = (0x11dafe5d23e1218086a365b99fbf3d3be72f6afd7d1f72623e6b071492d1122b,
     0x1d523cf1ddab1a1793132e78c866c0c33e26ba5cc220fed7cc3f870e59d292aa)
```

`d` is not a square and `−1` is a square mod `q`, so the Edwards addition law is complete. The derived values are:

```
ctx_bytes = "CIP179-POP/ctx/survey/v1" ‖ survey_tx_id ‖ BE2(survey_index)
H(ctx)    = hash_to_curve_b256(ctx_bytes)          ; checked by the verifier for every attestation
statement = int_le(first 31 bytes of
              blake2b_256("CIP179-POP/statement/v1" ‖ survey_tx_id ‖ BE2(survey_index) ‖ kh))
nullifier = x([K]·H(ctx))
ipk_bytes = "CIP179-POP/ipk/v1" ‖ LE32(ipk.x)
H(ipk)    = hash_to_curve_b256(ipk_bytes)          ; stored in the registry entry, checked by the
                                                   ;   registry when the entry is created

hash_to_curve_b256(m):            ; try-and-increment, as zkbk's ddh::hash_to_curve but with
  T = "CIP179-POP/ddh/hash-to-curve-b256/v1"   ; BLAKE2b-512 replaced by 2 x BLAKE2b-256
  for counter = 0, 1, 2, ...:
    pre = LE8(len(m)) ‖ m ‖ LE4(counter)
    dig = blake2b_256(T ‖ 0x00 ‖ pre) ‖ blake2b_256(T ‖ 0x01 ‖ pre)      ; 64 bytes
    y = int_le(first 63 bytes of dig) mod q
    greatest = (the last byte of dig is odd)                         ; try(m, counter) = (y, greatest)
    if u = (y² − 1) / (1 + d·y²) is a square mod q:
      x = 0 if u = 0, else the square root of u that is > (q − 1)/2 iff greatest
      P = [8]·(x, y)                                  ; clear the cofactor
      if P is not the identity (0, 1): return P
```

`1 + d·y²` is never zero because `−1/d` is not a square. `LE32(ipk.x)` is zkbk's `encode_public_key`, the first 32 bytes of the arkworks uncompressed encoding of `ipk`. The chain checks both hashes from hints ([Hint verification](#hint-verification)): the verifier checks `H(ctx)` in every attestation, and the registry checks `H(ipk)` once, when the entry is created ([Issuer registry](#issuer-registry)).

##### Verification on-chain (PoP)<a id="verification-on-chain"></a>

The ledger verifies an attestation in the transaction that carries it:

- The transaction withdraws from the verifier's reward account (the "withdraw-zero" pattern: the account is registered once, and each use withdraws its whole balance, normally 0). Every withdrawal from a script reward account runs the script, with the redeemer tagged `reward`. The verifier succeeds only if every attestation in its redeemer passes the checks below, so in a transaction included with `is_valid = true` all of them passed.
- For each attestation the verifier checks that:
  1. a reference input holds the registry NFT `(R, issuer)`, where `R` is the registry policy id the verifier is parameterized with, and an inline `IssuerDatum`;
  2. byte strings have the declared lengths, `0 ≤ survey_index < 2¹⁶`, `0 ≤ nullifier < q`, `0 ≤ today < 2³²`, and every datum integer is below `q` (the pairing check reduces public inputs modulo `q`, so without range checks `v` and `v + q` would both verify);
  3. `voter` is a required signer of the transaction;
  4. the validity interval has finite bounds within day `today`: lower bound `≥ today · 86 400 000` and upper bound `≤ (today + 1) · 86 400 000`, in POSIX milliseconds (the ledger makes the upper bound exclusive; an inclusive one must be smaller);
  5. the hint `h2c` passes [Hint verification](#hint-verification) for the `ctx_bytes` of the attestation's survey reference, which yields `H(ctx)`; the verifier never takes `H(ctx)` from the prover unchecked;
  6. the Groth16 equation `e(A, B) = e(α, β) · e(vk_x, γ) · e(C, δ)` holds, with `vk_x = IC₀ + Σᵢ xᵢ · ICᵢ₊₁` over the public inputs, `statement` computed from the attestation's survey reference and `voter`, and `ipk.x` and `H(ipk)` taken from the datum.
- The withdrawal amount is not checked: a third party can make the account's balance non-zero, and builders withdraw the exact balance. For certificates, the verifier accepts only the registration of its stake credential and rejects every other certificate, so nobody can unregister the account. Every other script purpose fails.

Plutus scripts cannot read transaction metadata (the Plutus V3 script context has no auxiliary data), so the verifier never sees the label `17` response. It does not need to: the attestation requires the signature of `kh`, the response's credential `[0, kh]` is proven by `kh` in `required_signers` (mechanism A), and that signature covers the whole transaction body, including the hash of the metadata (`auxiliary_data_hash`).

##### Redeemer and datum layouts (PoP)<a id="redeemer-and-datum-layouts"></a>

The verifier's parameters and redeemer, and the registry's datum and redeemers, are Plutus data:

```
VerifyingKey = Constr 0 [ alpha : bytes(48), beta : bytes(96), gamma : bytes(96),
                          delta : bytes(96), ic : [ bytes(48) ] ]   ; 9 points, IC₀ … IC₈
Redeemer     = [ + Attestation ]                    ; a non-empty list
Attestation  = Constr 0 [ survey_tx_id : bytes(32),
                          survey_index : int,
                          issuer       : bytes(32),   ; registry NFT asset name
                          voter        : bytes(28),   ; kh
                          today        : int,         ; day number floor(t / 86 400 000), t in POSIX ms
                          nullifier    : int,
                          h2c          : H2CHint,
                          proof_a      : bytes(48),   ; Groth16 proof: compressed G1 point
                          proof_b      : bytes(96),   ;   compressed G2 point
                          proof_c      : bytes(48) ]  ;   compressed G1 point
H2CHint      = Constr 0 [ counter : int, skips : [* int], x : int,
                          x2 : int, y2 : int, x4 : int, y4 : int, x8 : int, y8 : int ]
IssuerDatum  = Constr 0 [ ipk_x : int, ipk_y : int,             ; issuer Schnorr key (Jubjub)
                          prf_base_x : int, prf_base_y : int,   ; H(ipk)
                          revocation_root : int,                ; reserved, 0
                          admin : bytes(28),                    ; key hash that may update or close
                          info : bytes ]                        ; the issuer's authorization
RegistryMint = Constr 0 [ seed : OutputReference,               ; Register: create an entry
                          prf_hint : H2CHint ]                  ;   the hint for H(ipk)
             | Constr 1 [ ]                                     ; Retire: burn only
RegistrySpend = Constr 0 [ ] | Constr 1 [ ]                     ; Update | Close
OutputReference = Constr 0 [ transaction_id : bytes(32), output_index : int ]
```

The verifier takes two parameters, in this order: the registry policy id `R` (a byte string) and a `VerifyingKey`. The registry script takes none; its hash is `R`. Curve points use the compressed ZCash/IETF encoding of the Plutus BLS12-381 builtins [CIP-0381] (arkworks `serialize_compressed`). Byte strings longer than 64 bytes (`proof_b` and the G2 points of a `VerifyingKey`) are encoded in Plutus data as indefinite-length byte strings with chunks of at most 64 bytes, as the ledger requires.

##### Hint verification (PoP)<a id="hint-verification"></a>

`H2CHint` lets a script check a value of `hash_to_curve_b256` with field arithmetic only, without square roots or inversions: `counter` is the successful try, `skips[c]` shows that try `c < counter` failed, `x` is the root for the successful try, and `(x2, y2)`, `(x4, y4)`, `(x8, y8)` are the three doublings that clear the cofactor. The verifier checks the hint `h2c` of each attestation for the input `m = ctx_bytes`, and the registry checks the hint `prf_hint` of a `Register` redeemer for `m = ipk_bytes` of the new entry. Each MUST accept a hint for `m` if and only if all of the following hold, with arithmetic mod `q`:

```
require 0 ≤ counter ≤ 32 and len(skips) = counter
for c = 0, …, counter − 1:                                       ; skip proofs
  (y_c, _) = try(m, c)
  require y_c² = 1  or  skips[c]² · (1 + d·y_c²) = g · (y_c² − 1)
(y, greatest) = try(m, counter)
require 0 < x < q  and  x² · (1 + d·y²) = y² − 1                ; (x, y) is on the curve
require (x > (q − 1)/2) = greatest                               ; root check
for (X, Y, X′, Y′) in (x, y, x2, y2), (x2, y2, x4, y4), (x4, y4, x8, y8):
  require 0 ≤ X′ < q  and  0 ≤ Y′ < q
  require X′ · (Y² − X²) = 2·X·Y  and  Y′ · (2 + X² − Y²) = Y² + X²    ; (X′, Y′) = [2]·(X, Y)
require (x8, y8) ≠ (0, 1)
hash_to_curve_b256(m) = (x8, y8)
```

If these checks pass, `(x8, y8)` is exactly `hash_to_curve_b256(m)`: each PRF key has one nullifier per survey, and every registry entry for an issuer key has the same PRF base. Two of the checks carry that uniqueness, and a script that omits either is broken:

- **Skip proofs.** `skips[c]² = g·u_c` has a solution only if `u_c` is not a square, because `g` is not one, and `y_c² = 1` gives only the points `(0, ±1)`, which clear to the identity. A hint therefore cannot skip a try that yields a point and so reach a different point.
- **Root check.** The other root `−x` gives the point `−hash_to_curve_b256(m)`. With `−H(ctx)` the circuit's nullifier is `x([K]·(−H(ctx))) = q − nullifier`, and an entry whose PRF base is `−H(ipk)` lets every holder of the issuer's credentials prove with the key `−K`, which gives the same second nullifier. Without the check, every holder would have a second valid nullifier in every survey.

The doubling denominators `Y² − X²` and `2 + X² − Y²` equal `1 + d·X²·Y²` and `1 − d·X²·Y²` on the curve and are never zero because `d` is not a square, so each doubling has one output, which the range checks make canonical. A try whose point has small order although `y² ≠ 1` can be neither used nor skipped. Three values of `y` give such a point, `0` and the `y`-coordinates of the points of order 8, so this happens with probability `3/q ≈ 2⁻²⁵³` per try: a survey whose `H(ctx)` meets such a try cannot be attested, and an issuer key whose `H(ipk)` meets one cannot be registered. The bound `counter ≤ 32` caps the cost of a check and is part of the rule so that all scripts accept the same hints; an input needs a larger counter with probability about `2⁻³³` ([limitations](#personhood-eligibility-limitations-and-future-work)). Only `skips[c]² mod q` matters, so a skip witness is not unique: `−skips[c]` and `skips[c] + q` work as well. Provers SHOULD use the square root of `g·u_c` that is at most `(q − 1)/2` (`0` when `y_c² = 1`), and tools that decode hints MUST accept every integer that the scripts accept, for example by reducing `skips[c]` mod `q`.

##### Issuer registry (PoP)<a id="issuer-registry"></a>

An accepted issuer is anchored on-chain by a registry entry: a UTxO at an address whose payment credential is the registry script, holding one registry NFT and an inline `IssuerDatum`. The NFT's policy id is the registry script's hash. Its asset name is `blake2b_256("CIP179-POP/issuer/v1" ‖ seed_tx_id ‖ BE2(seed_index))`, where the seed is an output that the registering transaction must spend, so no two entries share a name. The registry script enforces these rules:

- **Register** (minting): the seed is spent and exactly one token of the registry policy is minted, with the asset name derived from the seed. Exactly one output carries it, with no other token of the policy and no reference script, at an address whose payment credential is the registry script, with an inline datum that decodes as an `IssuerDatum` whose integers are in `[0, q)`, whose `admin` is 28 bytes long and signs the transaction, whose `(ipk_x, ipk_y)` is a point of the Jubjub curve that is not of small order, that is, `ipk_x ≠ 0`, `ipk_y ≠ 0` and `ipk_x² + ipk_y² ≢ 0 (mod q)` (explained below), and whose `(prf_base_x, prf_base_y)` is `H(ipk)`, checked with the redeemer's `prf_hint` ([Hint verification](#hint-verification)).
- **Update** (spending): the datum's `admin` signs, and exactly one output at the registry script carries the same NFT, with no other token of the policy and no reference script, and an inline `IssuerDatum` whose `ipk_x`, `ipk_y`, `prf_base_x`, `prf_base_y` and `admin` are unchanged and whose `revocation_root` is in `[0, q)`. Only `revocation_root` and `info` can change.
- **Close** (spending): the datum's `admin` signs and the NFT is burned. The minting redeemer `Retire` allows burning only.
- An output that carries no registry NFT can be spent without conditions, so that nothing sent to the registry address by mistake is locked.

The keys and the PRF base of an entry therefore never change, no entry's key is of small order, and the PRF base of every entry is the hash of its key. The NFT sits alone so that no output holds two entries, and the output carries no reference script because in Conway the minimum fee of every transaction that references the entry would include a charge for it. Key `9` names entries by policy id and asset name, and the verifier reads the entry as a reference input: anchoring issuers needs no ledger change.

The check that `ipk` is not of small order is a soundness rule. The circuit takes only `ipk.x` (public input `0`) and verifies the issuer's signature under the point of the prime-order subgroup with that x-coordinate ([What an attestation proves](#what-an-attestation-proves)). For `x = 0` that point is the identity, under which anyone can make valid Schnorr signatures, so an entry whose `ipk_x` is `0` would let anyone make credentials, and hence attestations, for any number of PRF keys. For a point of the curve, the condition holds exactly when `[8]·ipk` is not the identity: `ipk_x = 0` holds exactly for the identity and the point `(0, −1)` of order 2, `ipk_y = 0` exactly for the two points of order 4, and `ipk_x² + ipk_y² ≡ 0` exactly for the four points of order 8. The six keys of small order whose `ipk_x` is not `0` admit no attestation at all, because no point of the subgroup has their x-coordinate; the registry refuses all eight.

Keys of mixed order, `P + T` with `P` a point of the subgroup and `T` a point of small order, neither of them the identity, pass the check and are harmless. If `T` has order 4 or 8, no point of the subgroup has the key's x-coordinate, so no attestation under the entry is possible. If `T` is `(0, −1)`, the key is `(−P.x, −P.y)`, whose x-coordinate is that of `−P`: attestations under the entry are verified under `−P`, and the PRF base, which depends only on the x-coordinate, is that of `−P`, so the entry behaves exactly like an entry for `−P`. In particular the *twin* `(x, −y) = −P + (0, −1)` of an issuer key `P = (x, y)` has the x-coordinate of `P`: an entry that carries it gives exactly the attestations and nullifiers of an entry that carries `P`, like a copy of the issuer's entry (below).

The check of `H(ipk)` at registration is essential, because the circuit takes `H(ipk)` as a public input. An entry for an issuer's key whose PRF base were a known multiple `[m]·H(ipk)`, for example `−H(ipk)`, would let every holder of that issuer's credentials prove with the key `K·m⁻¹ mod ℓ` under it, and so obtain a second nullifier in every survey. With the check, every entry that carries an issuer's key, including an entry registered by somebody else, gives that issuer's holders the same nullifiers. Tools that accept the deployment ([Accepted deployments](#accepted-deployments)) therefore need not check an entry's datum against the rules of `Register` themselves, neither that its key is a point of the curve not of small order nor that `(prf_base_x, prf_base_y) = H(ipk)`. A tool MAY check both as defence in depth, for the datum that an attestation was verified against, namely the datum of the reference input that holds the entry's NFT in the attestation's transaction. Every datum an entry has had gives the same result, so a tool MAY check each entry once, for example at the output that minted its NFT; the check MUST NOT require the entry to exist at tally time, since closing an entry stops new attestations under it but does not withdraw the attestations already made. An entry that fails the check, because its key is off the curve or of small order or its PRF base is not `H(ipk)`, shows that the registry does not enforce the rules above, so the deployment is not accepted ([Accepted deployments](#accepted-deployments), item 2).

Registration is permissionless, and the registry does not tie an entry's `admin` to its key. An entry that copies an issuer's key adds no nullifiers, but its `admin` can close it at any time, which stops new attestations under it for every survey that lists it, and would control its `revocation_root` once revocation exists ([Validity window and lifecycle](#validity-window-and-lifecycle)). An issuer therefore *authorizes* each entry it controls by setting the entry's `info` to a Schnorr signature by `ipk` over Jubjub, in the form zkbk uses [zkbk]:

```
auth_message = "CIP179-POP/registry-auth/v1" ‖ asset_name ‖ admin     ; the entry's NFT name and admin
info         = LE32(s) ‖ e                                            ; 64 bytes, s an integer, e 32 bytes
R            = [s]·G + [int_le(e) mod ℓ]·ipk
valid iff  ipk is a point of the prime-order subgroup other than the identity, s < ℓ, and
           e = blake2s_256(LE32(ipk.x) ‖ LE32(ipk.y) ‖ LE32(R.x) ‖ LE32(R.y) ‖ auth_message)
```

where `ipk = (ipk_x, ipk_y)` is taken from the entry's datum. To sign, the issuer picks a fresh random `k`, sets `R = [k]·G`, computes `e` as above and `s = k − int_le(e)·isk mod ℓ`. An entry is authorized if its datum's `info` is a valid signature. The signed message never changes over the entry's life, because the asset name and `admin` are fixed, so the issuer can sign before or after the entry is created (`Update` can set `info`), and whether a signature is valid does not depend on the version of the datum that carries it. An authorization proves control of `ipk`, not that the issuer is trustworthy: which issuers to trust is the survey creator's choice ([Sybil model 0 and issuers](#sybil-model-0-and-issuers)).

The subgroup condition makes an authorization meaningful whatever the registry: under a key of small order, which the registry refuses, anyone can make valid Schnorr signatures. It also leaves out keys of mixed order, which the registry accepts but issuers do not generate, so an entry with such a key, a twin included, is never authorized. Survey creators SHOULD list only authorized entries in key `9`, and tools report for each listed entry whether it is authorized ([Tool Output Requirements](#tool-output-requirements)). Authorization does not change the personhood tally: attestations under an entry that copies an issuer's key, or carries its twin, carry the same nullifiers as attestations under the issuer's own entry.

##### Accepted deployments (PoP)<a id="accepted-deployments"></a>

Key `9` names its scripts and its verifying key by hash, and a hash does not show what a script checks. Anyone can register the reward account of any script, for example one that accepts every redeemer, and name its hash as `verifier`: a script stake credential can be registered with the legacy `stake_registration` certificate (Conway certificate tag 0), which needs no witness. Attestations "verified" by such a script prove nothing, and their number is unbounded. The same holds for a genuine verifier that embeds a verifying key with a known trapdoor, and for a registry that does not keep entries unique, their keys fixed and not of small order, and their PRF bases equal to `H(ipk)`. Before presenting a personhood tally, a tool MUST therefore establish that the survey's policy names an *accepted deployment*:

1. **Verifying key.** `circuit_id` is the `circuit_id` of a verifying key `VK` of the attestation circuit that comes from a trusted setup the tool accepts, such as a multi-party ceremony with a published transcript. A key whose trapdoor is known, such as any key from the fixed-seed test setup of [zkbk], MUST NOT be accepted.
2. **Registry.** Every `issuer_ref` of the policy names the same registry policy id `R`, and `R` is the script hash of an issuer registry that enforces the rules of [Issuer registry](#issuer-registry), normally the audited reference script.
3. **Verifier.** `verifier` is the script hash of the reference verifier with the parameters `R` and `VK`: if `(program 1.1.0 T)` is the audited reference verifier program, this is the Plutus V3 script whose program is `(program 1.1.0 [[T (con data R)] (con data VK)])`, with `R` a byte string and `VK` a `VerifyingKey` ([Redeemer and datum layouts](#redeemer-and-datum-layouts)). It is the script that `aiken blueprint apply` produces from the two parameters in this order. Its hash is `blake2b_224(0x03 ‖ s)`, with `s` the CBOR byte string that holds the program's flat encoding.

Instead of checking items 2 and 3 itself, a tool MAY rely on a published list of audited deployments, triples `(verifier, circuit_id, registry policy id)`: the policy then names an accepted deployment if its `verifier`, its `circuit_id` and the policy id of every `issuer_ref` match one triple, and item 1 holds for that `circuit_id`. Instead of item 3, a tool MAY re-verify every attestation off-chain with all six checks of [Verification on-chain](#verification-on-chain) under `VK`. If the policy does not name an accepted deployment, the tool MUST NOT present a personhood tally for the survey: it reports the plain Keyholder count and SHOULD say which item failed. Tools MUST disclose how they established items 1 to 3 ([Tool Output Requirements](#tool-output-requirements)).

##### Sybil model 0 and issuers (PoP)<a id="sybil-model-0-and-issuers"></a>

Issuance follows `IssuePHC` of [CGLMPS26] Fig. 3; the reference implementation fixes its messages in [SPEC] §3.1. The applicant sends its issuer-specific pseudonym `P_U = [K]·H(ipk)`, its holder key `pk_U`, the requested attributes and evidence of its identity, with two proofs: `π_PRF`, a proof of knowledge of `K` (the paper's `NIZK_PRF`, here a Schnorr proof, as [CGLMPS26] §9.1 suggests), and `π_pk`, a proof of knowledge of the secret key of `pk_U` (the paper's `NIZK_pk`, here a Schnorr signature by `pk_U`). The issuer MUST check that `P_U` and `pk_U` are points of the prime-order subgroup other than the identity, and MUST verify both proofs. The credential certifies `x(P_U)` as the pseudonym attribute and `pk_U` as the holder key that signs the statement of every attestation.

The nullifier `x([K]·H(ctx))` depends only on the PRF key `K` and the survey, so a person has as many nullifiers in a survey as they hold PRF keys certified by the accepted issuers. Sybil model `0` assumes that this number is at most one. Its guarantee therefore rests on every accepted issuer following the rules below, and a survey MUST NOT list under `sybil_model` `0` an issuer that does not:

- **One PRF key per person.** The issuer MUST record `P_U` against the person's identity as established by its applicant validation, and MUST NOT certify a different pseudonym for that person under the same issuer key. It MUST store the record durably before it delivers the credential: if the record of a delivered credential were lost, for example in a crash, the same person could obtain a second credential with a different `K`.
- **Renewal.** A request for an identity that the issuer has already recorded is a renewal. The issuer MUST refuse it unless it carries the recorded `P_U` (with fresh proofs); the new credential then certifies the same pseudonym, hence the same `K` and the same nullifiers, with a new `expiry`. A renewal with a fresh `K` would give the person a second nullifier in every survey whose response window contains a day on which the old credential is valid and a day on which the new one is, even if the two validity periods do not overlap.
- **Key rotation.** A new issuer key is a new registry entry `ipk′`, under which the person's pseudonym is `P′_U = [K]·H(ipk′)`. Before certifying `P′_U` for a person whose pseudonym `P_U` it recorded under `ipk`, the issuer MUST verify a proof that `P′_U` and `P_U` have the same discrete logarithm with respect to `H(ipk′)` and `H(ipk)` (a Chaum–Pedersen proof [CP92]). A policy MUST NOT list two entries of an issuer that does not link its keys in this way.
- **Key loss.** A person who loses `K` cannot renew. Certifying a new `K` for them is outside Sybil model `0` (a holder who still has the old key could count twice, as with a renewal under a fresh `K`), so holders SHOULD back up `K`.

Several issuers satisfy Sybil model `0` jointly only if, in addition, no person holds credentials with different PRF keys from two of them, for example because their populations are disjoint ([limitations](#personhood-eligibility-limitations-and-future-work)). The reference implementation's mock issuer records each identifier with its `P_U` and revocation identifier, saves the record before it returns the credential, accepts a request for a known identifier only as a renewal with the same `P_U`, and does not implement issuer key rotation.

##### Eligibility and the personhood tally (PoP)<a id="eligibility-and-the-personhood-tally"></a>

For a survey `S` whose personhood policy names an accepted deployment ([Accepted deployments](#accepted-deployments)) with registry policy id `R`, the personhood tally is computed as follows:

1. Only transactions included with `is_valid = true` are considered; a transaction whose validity the tool's data source does not state is left out, and the tally is reported as incomplete ([Overview](#overview)).
2. An *attestation* for `S` is an `Attestation` entry `e` in the `reward` redeemer of a withdrawal from the reward account of the policy's `verifier`, in a transaction that follows the definition of `S` in chain order `(slot, tx_index_in_block)` and whose epoch is `<= end_epoch`, such that `(e.survey_tx_id, e.survey_index) = S` and `(R, e.issuer)` is one of the policy's issuers. A `reward` redeemer names its withdrawal by an index: the position of the withdrawal's reward account in the ledger's order of the transaction's withdrawals map, by network, then by credential, script credentials before key credentials and each kind by the bytes of its hash. A tool that resolves the index in another order, for example the order in which its data source lists the withdrawals, can take another script's redeemer for the verifier's. A tool MAY instead rely on a data source that names the script of each redeemer. The ledger has already checked the proof, the signature of `e.voter` and the presence of the registry entry, whose datum the registry keeps well formed ([Issuer registry](#issuer-registry)). An attestation counts even if its registry entry has been closed since.
3. For each nullifier, the *latest* attestation in chain order `(slot, tx_index_in_block, position in the redeemer list)` binds its `voter`. These voters are the *eligible keys* of `S`. A person can therefore move to a new response key, for example after losing one, by attesting again; the previous key then stops being eligible.
4. Keyholder responses to `S` are validated and deduplicated exactly as in the rest of this CIP (the latest valid response per `(survey_ref, 4, credential)`). A response counts in the personhood tally if and only if its credential is `[0, kh]` with `kh` an eligible key. Each nullifier yields at most one eligible key, so each nullifier, and under the policy's `sybil_model` each person, contributes at most one counted response. Whether the attestation comes before or after the response does not matter.
5. For each `issuer_ref` of the policy, the tool reports whether the entry is authorized by its issuer ([Issuer registry](#issuer-registry)). Authorization does not affect the count. If the tool finds a listed entry whose datum breaks a rule of `Register`, for example a key of small order or a PRF base other than `H(ipk)` ([Issuer registry](#issuer-registry)), the registry does not enforce those rules: the deployment is not accepted ([Accepted deployments](#accepted-deployments), item 2), and the tool presents no personhood tally.
6. Responses of other roles are tallied exactly as without a policy and are reported separately.

The attestation is normally carried by the response transaction itself. It MAY instead be carried by any other transaction that follows the survey's definition, up to `end_epoch`: for example by an earlier one when a person corrects their answers with a new response from the same key, which then needs no new proof. Nullifiers are integers in `[0, q)`, made canonical by the verifier's range check; tools that print them use their 32-byte big-endian encoding.

##### Validity window and lifecycle (PoP)<a id="validity-window-and-lifecycle"></a>

- **`today`.** An attestation proves that the credential is valid on day `today`, the UTC day number `⌊t / 86 400 000⌋` of a POSIX time `t` in milliseconds: its holder is an adult and the credential has not expired. Because the verifier confines the transaction's validity interval to that day, `today` is the day of inclusion, and a transaction that is not included by the end of the day must be proved again.
- **Expiry.** The credential's `expiry` attribute ends its use. A renewed credential certifies the same PRF key ([Sybil model 0 and issuers](#sybil-model-0-and-issuers)), so the holder's nullifiers do not change.
- **Revocation** is not supported yet. Credentials already carry a revocation identifier and the issuer datum reserves `revocation_root`, so revocation can be added as in [CGLMPS26] §5.4, by also proving that the credential's identifier is not on the issuer's published revocation list, without changing the credential format. That requires a new circuit, hence a new `verifier` and `circuit_id`. Until then a credential stays usable until it expires.

##### Relayed responses (PoP)<a id="relayed-responses"></a>

A person who answers through a relayer, which builds the transaction and pays its fee so that the person's own wallet does not appear on-chain ([limitations](#personhood-eligibility-limitations-and-future-work), *Privacy*), co-signs the transaction as `kh` and hands it back. Whoever holds a co-signed transaction decides whether and when it is submitted. CIP-179 counts the latest valid response of each credential, and the personhood tally binds the latest attestation of each nullifier, so a relayer that held a co-signed transaction back could submit it after the person's later one and so choose which of the person's answers counts. Therefore:

- Every transaction that carries a person's response, with or without an attestation, MUST have an upper validity bound (`invalid_hereafter`) at most a short time after it is built (600 slots in the reference implementation) and no later than the first slot of epoch `end_epoch + 1`. An attestation confines its transaction to the day `today` ([Verification on-chain](#verification-on-chain)), which still leaves up to a day; a changed answer, which carries no attestation, would otherwise have no bound at all.
- Before co-signing, the person's wallet MUST check that the transaction has such a bound and, if it carries an attestation, that the attestation is the redeemer of the withdrawal from the reward account of the policy's `verifier` and that this withdrawal takes the account's whole balance. It MUST NOT co-sign a transaction that fails these checks.
- The wallet MUST NOT make a new response or attestation for the survey while a transaction that it co-signed for the survey can still be included, that is, until that transaction is on-chain or its upper bound has passed.

A relayer can then still delay or drop a response, but only until the bound has passed, and it cannot make an older answer count after a newer one. A person who turns away from an unresponsive relayer waits at most until then.

</div>

### Governance Action Linkage

Linkage is **Action → Survey**: any governance action references a survey through its anchor metadata. The survey is always valid standalone.

Linkage is a discovery relationship. It does not restrict who may respond: every role in `eligible_roles` participates as it would standalone, and voting on the linked action is optional ([Linked survey response rules](#linked-survey-response-rules)).

A governance action's anchor is a [CIP-108](https://github.com/cardano-foundation/CIPs/tree/master/CIP-0108) governance-metadata document. To link a survey it MUST carry a `cip179` object **inside the CIP-108 `body`**, so the link is covered by the author witness:

```jsonc
"body": {
  "title": "Fund the Ekklesia incentives implementation",
  "abstract": "…",
  "motivation": "…",
  "rationale": "Parameter values to initialize are gathered in the linked CIP-179 survey.",
  "cip179": {
    "specVersion": 5,
    "kind": "survey-link",
    "surveyTxId": "<hex-encoded 32-byte transaction id>",
    "surveyIndex": 0
  }
}
```

Its `@context` MUST define the CIP-179 terms ([below](#cip-179-context-terms)) so `body.cip179` survives canonicalization and stays under the author witness, rather than being silently dropped.

Field notes:

- `specVersion` — CIP-179 revision the link conforms to (integer).
- `kind` — MUST be `"survey-link"`.
- `surveyTxId` — survey definition transaction id, hex-encoded (compared case-insensitively).
- `surveyIndex` — non-negative integer index into that transaction's payload array; a missing or malformed index is a broken link (reject it), never a fallback to `0`.

Validation rules:

- `(surveyTxId, surveyIndex)` MUST resolve to an existing survey definition under label `17`.
- Tooling MUST derive `linked_action_id` from the action carrying the anchor — one id per linking action. A survey MAY be linked by more than one action; its linked actions are the set of these ids, which a mechanism-B binding matches against.
- The survey `end_epoch` MUST equal the action's expiry epoch.
- If linkage validation fails, tooling MUST NOT attach the survey; it remains valid standalone.

An action MAY resolve (ratify, enact, expire) before its expiry epoch; the survey is unaffected and keeps accepting responses through `end_epoch`. The vote binding (mechanism B) is available only while the action is votable; afterwards responses use mechanism A ([Credential proof](#credential-proof)). This needs no window bookkeeping by readers: the ledger only accepts votes on actions still in the proposal set, so any on-chain binding was necessarily cast while the action was votable.

#### CIP-179 @context terms

A linking anchor MUST extend the CIP-108 `@context` with the CIP-179 namespace and `cip179` term (as CIP-108 nests `references`). Namespace at the context root:

```json
"CIP179": "https://github.com/cardano-foundation/CIPs/blob/master/CIP-0179/README.md#"
```

and the `cip179` term **inside the `body` context**:

```json
"cip179": {
  "@id": "CIP179:link",
  "@context": {
    "specVersion": "CIP179:specVersion",
    "kind":        "CIP179:kind",
    "surveyTxId":  "CIP179:surveyTxId",
    "surveyIndex": "CIP179:surveyIndex"
  }
}
```

Every `cip179` sub-field MUST be mapped; the CIP-108 context sets no `@vocab`, so an unmapped field is dropped from the witnessed body (though still present in raw JSON) — an inconsistency to avoid.

#### Conway voter tag to CIP-179 role mapping

| Conway voter tag | Conway meaning | CIP-179 role |
|:-----------------|:---------------|:-------------|
| 0 | CC hot key credential | CC (2) |
| 1 | CC hot script credential | CC (2) |
| 2 | DRep key credential | DRep (0) |
| 3 | DRep script credential | DRep (0) |
| 4 | SPO pool cold key credential | SPO (1) |

#### Linked survey response rules

A linked response is validated exactly like a standalone one, credential proof plus role validation, and MUST be accepted on that basis alone; it is **not** required to carry a `voting_procedures` entry.

A response MAY additionally **bind** itself to a linked governance vote with a `voting_procedures` entry, which is the only mechanism supporting Plutus-script credentials. A `voting_procedures` entry counts as a **binding** iff all of:

- Its voter credential matches the response `credential`.
- It votes on one of the actions linked to the survey.
- The role derived from the voter tag (mapping above) matches the claimed role, necessarily one of `{DRep, SPO, CC}`, the roles with a Conway voter type; Stakeholder and Keyholder can never bind.

A binding satisfies credential proof on its own (mechanism B). A `voting_procedures` entry that fails any of these checks — a vote on an unrelated action, a mismatched role — is simply not a binding: it neither proves nor invalidates, and the response is evaluated by mechanism A alone, exactly like one carrying no vote at all.

### Epoch Semantics<span style="color:blue"> (PoP)<a id="epoch-semantics"></a></span>

- `end_epoch` MUST be greater than the current epoch when the definition transaction is included.
- `response_epoch` is derived from the response transaction's inclusion slot; responses with `response_epoch > end_epoch` are invalid.
- `end_epoch` is the snapshot epoch for tally-time re-verification ([Validation phases](#validation-phases)) and the canonical snapshot reference for any downstream weighting/aggregation.
- <span style="color:blue">A personhood attestation counts only if its transaction follows the survey's definition in chain order and its epoch is `<= end_epoch` ([Personhood eligibility (Keyholder role)](#personhood-eligibility-keyholder-role)).</span>
- <span style="color:blue">A linked survey's `end_epoch` is its action's expiry epoch ([Governance Action Linkage](#governance-action-linkage)), the epoch of the proposal plus the protocol parameter `govActionLifetime`, so a survey published before its action fixes the epoch of the proposal. The proposal transaction SHOULD therefore have the first slot of the next epoch as its upper validity bound (`invalid_hereafter`): it is then included in the planned epoch or not at all. Its anchor document must also be available when it is built: with `cardano-cli` 11.0, as observed in the reference implementation, `transaction build` downloads the document and refuses the transaction if the document does not match the anchor hash or if its URL is a `file://` URL, so the document has to be reachable over HTTP(S) or IPFS.</span>

### Weighting and Aggregation (out of scope)<span style="color:blue"> (PoP)<a id="weighting-and-aggregation-out-of-scope"></a></span>

This CIP records _who responded, in what role, with what selection_. Every valid response is one recorded response. How recorded selections are weighted or aggregated into an outcome (one-per-credential, by stake, by pledge, quadratic, Borda, …) is decided by the consumer of the recorded vote set, outside this CIP. Weighting changes nothing the respondent signs, only result interpretation; keeping it out of scope lets the same recorded set be re-tallied under any rule and avoids baking an inevitably incomplete enumeration of modes into the format. `role` is an eligibility/UI hint, never a weighting mode.<span style="color:blue"> The personhood tally of a survey with a personhood policy (key `9`) is specified by this CIP ([Personhood eligibility (Keyholder role)](#personhood-eligibility-keyholder-role)) but applies no weights: it is the Keyholder count restricted to eligible keys, with at most one counted response per nullifier, which is one per person subject to the policy's Sybil model and the trust placed in the accepted issuers. Weighting it, or combining it with other tallies, remains downstream.</span>

### Tool Output Requirements<span style="color:blue"> (PoP)<a id="tool-output-requirements"></a></span>

- Tools SHOULD expose per-role participation tallies (with per-question abstain counts) as primary outputs whenever multiple roles are eligible.
- Tools MUST NOT present a weighted or merged total as produced or sanctioned by this CIP; downstream weighting MUST disclose its policy and snapshot basis.
- Audit/export output SHOULD include role, `credential`, counted/excluded status, and exclusion reason.
- <span style="color:blue">For a survey with a personhood policy, tools SHOULD report the personhood tally of Keyholder responses next to the plain Keyholder count, never merged with it. They MUST disclose the policy applied (`verifier`, `circuit_id`, accepted issuers, `sybil_model`); how its deployment was accepted ([Accepted deployments](#accepted-deployments)), namely the reference scripts and trusted setup, or the list of audited deployments, that the tool relied on; and, for each accepted issuer entry, whether its issuer has authorized it ([Issuer registry](#issuer-registry)). A tool that does not accept the deployment reports no personhood tally and SHOULD say why. Audit output SHOULD give "no eligible attestation" as the exclusion reason of a Keyholder response that the personhood tally leaves out.</span>
- A canonical tally interchange format is deferred; see [Limitations and Future Extensions](#limitations-and-future-extensions).

### CBOR Diagnostic Examples

#### Survey definition with multi-select and ranking questions

```cbor-diag
{17: [0, [                                      / tag 0 = definitions /
  {                                             / survey_definition (map) /
    0: 5,                                       / spec_version /
    1: [0, h'cdcdcdcd...cd'],                   / owner: key-based /
    2: "Dijkstra hard-fork CIP shortlist",      / title (fits in 64 bytes) /
    3: ["Select candidate CIPs for potential",  / description (chunked) /
        " inclusion in the Dijkstra hard fork."],
    4: [0],                                     / eligible_roles: DRep /
    5: 504,                                     / end_epoch /
    6: [0],                                     / submission_mode: public /
    7: [                                        / questions /
      [2,                                       / multi-select (tag 2) /
        ["Which CIPs should be shortlisted",    / prompt (chunked) /
         " for Dijkstra?"],
        ["CIP-0108", "CIP-0119",                / options /
         "CIP-0136", "CIP-0149"],
        1,                                      / min_selections /
        4                                       / max_selections /
      ],
      [3,                                       / ranking (tag 3) /
        "Rank shortlisted CIPs by priority",    / prompt (fits in 64 bytes) /
        ["CIP-0108", "CIP-0119",                / options /
         "CIP-0136", "CIP-0149"],
        1,                                      / min_ranked /
        3                                       / max_ranked: rank up to top 3 /
      ]
    ]
  }
]]}
```

#### Survey definition in external-content mode with a points-allocation question

```cbor-diag
{17: [0, [                                      / tag 0 = definitions /
  {                                             / survey_definition (map) /
    0: 5,                                       / spec_version /
    1: [0, h'cdcdcdcd...cd'],                   / owner /
    2: "",                                      / title empty (external) /
    3: "",                                      / description empty (external) /
    4: [0, 1, 3],                               / eligible_roles: DRep, SPO, Stakeholder /
    5: 612,                                     / end_epoch /
    6: [0],                                     / submission_mode: public /
    7: [
      [5,                                       / points-allocation (tag 5) /
        "",                                     / prompt empty (external) /
        4,                                      / option_count = 4 (labels off-chain) /
        100                                     / budget = 100 points /
      ]
    ],
    8: [ "ipfs://bafy...survey", h'aaaa...aa' ] / content_anchor: external text + hash /
  }
]]}
```

#### Survey response

```cbor-diag
{17: [1, [                                         / tag 1 = responses /
  {                                                / survey_response (map) /
    0: 5,                                          / spec_version /
    1: [h'efefefef...ef', 0],                      / survey_ref: (TxId, index 0) /
    2: 0,                                          / role: DRep /
    3: [0, h'abababab...ab'],                      / credential: key-based /
    4: [                                           / answers /
      [2, 0, [1, 3]],                              / multi-select: q0, options 1 & 3 /
      [3, 1, [3, 1, 0]]                            / ranking: q1, prefer opt 3 > 1 > 0 /
    ],
    5: [ "ipfs://bafy...rationale", h'bbbb...bb' ] / optional voter rationale /
  }
]]}
```

(Had the q0 answer been omitted, it would count as an abstain on q0.)

#### Survey cancellation

```cbor-diag
{17: [2, [                               / tag 2 = cancellations /
  [h'efefefef...ef', 0]                  / survey_ref to cancel /
]]}
```

<div style="color:blue">

#### Survey definition with a personhood policy (PoP)

```cbor-diag
{17: [0, [                                         / tag 0 = definitions /
  {                                                / survey_definition (map) /
    0: 5,                                          / spec_version (unchanged) /
    1: [0, h'cdcdcdcd...cd'],                      / owner: key-based /
    2: "One-person-one-vote signal",               / title /
    3: "Keyholder responses count once per person (key 9).",
    4: [0, 4],                                     / eligible_roles: DRep, Keyholder /
    5: 665,                                        / end_epoch /
    6: [0],                                        / submission_mode: public /
    7: [
      [1,                                          / single-choice (tag 1) /
        "Do you support the proposal?",            / prompt /
        ["Yes", "No", "Abstain"]                   / options /
      ]
    ],
    9: [                                           / personhood_policy /
      h'af3a1581...5edb',                          / verifier: script hash /
      h'36de50bc...211c',                          / circuit_id /
      [[h'f5106ba8...a911', h'9f51e8b8...097c']],  / issuer: registry policy id, NFT name /
      0                                            / sybil_model /
    ]
  }
]]}
```

DRep responses are tallied as usual. Keyholder responses are also tallied as usual, and those with an eligible key additionally form the personhood tally.

#### Keyholder response with a personhood attestation (PoP)

```cbor-diag
{17: [1, [                                      / tag 1 = responses /
  {                                             / survey_response (map) /
    0: 5,                                       / spec_version /
    1: [h'8438ddf4...cfa1', 0],                 / survey_ref /
    2: 4,                                       / role: Keyholder /
    3: [0, h'dc7175d9...4724'],                 / credential: [0, kh] /
    4: [[1, 0, 0]]                              / single-choice: q0, option 0 ("Yes") /
  }
]]}
```

The response itself is an ordinary Keyholder response. What makes it count in the personhood tally is the rest of its transaction: `kh` in `required_signers` (body key 14, mechanism A); a withdrawal of the verifier's reward-account balance, normally 0, in `withdrawals` (body key 5), whose `reward` redeemer is the attestation list below; the registry entry as a reference input; and a validity interval within day `today`. A relayer may supply and sign for the fee inputs, while the person signs as `kh` ([Relayed responses](#relayed-responses)).

#### Attestation redeemer (PoP)

Plutus data in CBOR diagnostic notation: tag 121 is `Constr 0`, `_` marks indefinite length, and integers of 2⁶⁴ or more are bignums (tag 2). Values are abbreviated; the full ones are in the test vector [attestation-redeemer.json](docs/cip179-extension-examples/attestation-redeemer.json). It is a real attestation made by the reference prover: its Groth16 proof verifies under the verifying key that the example survey's `circuit_id` names.

```cbor-diag
[_                                                       / Redeemer: list of Attestation /
  121([_                                                 / Attestation /
    h'8438ddf4...cfa1',                                  / survey_tx_id /
    0,                                                   / survey_index /
    h'9f51e8b8...097c',                                  / issuer: registry NFT asset name /
    h'dc7175d9...4724',                                  / voter: kh /
    20728,                                               / today: 2026-10-02 /
    2(h'0c5445c5...beee'),                               / nullifier /
    121([_                                               / H2CHint /
      2,                                                 / counter: tries 0 and 1 failed /
      [_ 2(h'1abd970f...998c'), 2(h'07dd7f4c...bbea')],  / skips: proofs that u_0, u_1 are non-squares /
      2(h'596f095b...ec9f'),                             / x /
      2(h'53594969...fe63'), 2(h'60bccc89...6b22'),      / (x2, y2) /
      2(h'2c24020b...87ec'), 2(h'59173620...cb00'),      / (x4, y4) /
      2(h'0797f428...944b'), 2(h'16f6e1e3...a80f')       / (x8, y8) = H(ctx) /
    ]),
    h'92b585a6...75f4',                                  / proof_a: 48 bytes /
    (_ h'b8956333...5ae6', h'd2fc670e...ce57'),          / proof_b: 96 bytes in two chunks /
    h'b3a1f699...6a26'                                   / proof_c: 48 bytes /
  ])
]
```

#### Registry entry (PoP)

The registry entry that the attestation above references, in the same notation: the `Register` minting redeemer of the transaction that created it, then its inline `IssuerDatum`. The full values are in the test vector [txctx-personhood-attestation.json](docs/cip179-extension-examples/txctx-personhood-attestation.json) (`registryEntry`).

```cbor-diag
121([_                                                   / RegistryMint: Register /
  121([_ h'0a9f6aff...135d', 0]),                        / seed: OutputReference /
  121([_                                                 / prf_hint: H2CHint /
    2,                                                   / counter: tries 0 and 1 failed /
    [_ 2(h'0160d9c8...344b'), 2(h'0b25b342...f353')],    / skips /
    2(h'2a0ea528...ec57'),                               / x /
    2(h'0e14868a...0d97'), 2(h'38490dd0...4b54'),        / (x2, y2) /
    2(h'2f1b24db...c98e'), 2(h'193e124b...fc10'),        / (x4, y4) /
    2(h'2940140f...990b'), 2(h'2369e022...cefc')         / (x8, y8) = H(ipk) /
  ])
])
```

```cbor-diag
121([_                                                   / IssuerDatum /
  2(h'673772ae...3a20'), 2(h'3b4fb28a...ba08'),          / ipk_x, ipk_y /
  2(h'2940140f...990b'), 2(h'2369e022...cefc'),          / prf_base_x, prf_base_y: H(ipk) /
  0,                                                     / revocation_root /
  h'2dcf3458...054f',                                    / admin /
  h'48d5e04d...8770'                                     / info: the issuer's authorization, 64 bytes /
])
```

The registry accepted the entry because the hint yields `(prf_base_x, prf_base_y)` for the input `"CIP179-POP/ipk/v1" ‖ LE32(ipk_x)`, and tools report it as authorized because `info` is a valid signature by `ipk` on `"CIP179-POP/registry-auth/v1" ‖ asset_name ‖ admin`, with `asset_name = h'9f51e8b8...097c'` derived from the seed.

#### Test vectors (PoP)

Machine-readable versions, in the JSON representation of this CIP's examples (integer map keys as JSON object keys, byte strings as lowercase hex), are in [docs/cip179-extension-examples/](docs/cip179-extension-examples/):

| Vector | Main expectation |
|:--|:--|
| [survey-personhood-keyholder.json](docs/cip179-extension-examples/survey-personhood-keyholder.json) | Definition with key `9` and `eligible_roles` `[0, 4]`. Valid under the unmodified version-5 schemas, which allow unknown keys; key `9` matches [personhood-policy.schema.json](docs/cip179-extension-examples/personhood-policy.schema.json). |
| [response-keyholder-attested.json](docs/cip179-extension-examples/response-keyholder-attested.json) | Keyholder response with credential `[0, kh]` choosing option `0`; counted in the personhood tally because `kh` is an eligible key. |
| [attestation-redeemer.json](docs/cip179-extension-examples/attestation-redeemer.json) | The `reward` redeemer in cardano-cli's detailed JSON schema for script data: one `Attestation` for `(survey_ref, kh)` with the `H(ctx)` hint (`counter` = 2), the nullifier and a real Groth16 proof from the reference prover. The statement is not part of the redeemer: the verifier computes it, and the transaction context records it. |
| [txctx-personhood-attestation.json](docs/cip179-extension-examples/txctx-personhood-attestation.json) | Transaction context: `kh` as required signer, the zero withdrawal, the registry reference input with its `IssuerDatum`, a validity interval within day `today`, the earlier position of the survey definition, the derived public inputs (statement included), the registry entry as its `Register` transaction created it (the `H(ipk)` hint in the redeemer, the issuer's authorization in `info`), the verifying key that `circuit_id` names, test secrets that reproduce the public values, the expected tally, and variants (`is_valid = false`; a later attestation with the same nullifier; a late attestation; an attestation before the definition; an issuer outside the policy; a wrong `H(ipk)` and an issuer key of small order, both refused by the registry; a closed registry entry; a copycat entry with a copied authorization; deployments that are not accepted; the other root, giving `−H(ctx)` and the nullifier `q − nullifier`, or `−H(ipk)`). The verifier script hash and the registry policy id are those of the reference scripts of [SPEC] version 1.2, which are not audited: the registry's script hash, and the hash of the verifier applied to it and to the vectors' verifying key ([Accepted deployments](#accepted-deployments), item 3), given with the verifier's hash before parameter application. They change whenever the scripts change. |

The scripts in `tools/` of that directory generate the vectors from a snapshot of the reference prover's output and cross-check every value of it that does not need the prover, including both hints and the authorization signature (`gen_vectors.py`), check the vectors, that the examples above show their values and, where the reference implementation's published scripts are at hand, that the registry and verifier-template hashes are theirs (`validate_vectors.py`), and check the Groth16 equation with the Plutus BLS12-381 builtins (`check_proof.py`, which needs Aiken).

</div>

### Block Explorer and dApp Implementation Guide<span style="color:blue"> (PoP)<a id="block-explorer-and-dapp-implementation-guide"></a></span>

1. Discover survey definitions by scanning label `17` for payloads with tag `0`.<span style="color:blue"> In this and every later step, consider only transactions included with `is_valid = true` ([Overview](#overview)).</span>
2. Discover cancellations (tag `2`) and mark cancelled surveys as inactive.
3. Optionally discover governance actions whose anchor `body.cip179.kind` equals `"survey-link"`.
4. For each such action, resolve its `(surveyTxId, surveyIndex)` to the survey, derive the action's `linked_action_id`, and check that the survey's `end_epoch` equals the action's expiry epoch. A survey MAY thus be linked by several actions. (Linkage does not restrict which roles may respond.)
5. Discover responses (tag `1`) and resolve each to its survey via `survey_ref`.
6. Reject responses to cancelled surveys.
7. Validate each answer against its question's type and constraints; treat questions without an answer item as abstains (reject the whole response if a `required` question is omitted).
8. Verify each response's `credential` by either mechanism of [Credential proof](#credential-proof): (A) `required_signers` or (B) a ledger-validated `voting_procedures` binding — voter credential, linked action, and voter-tag role all matching (sufficient alone; the only path for Plutus-script credentials). An entry failing those checks is not a binding; fall back to (A). Then validate role membership against ledger state.
9. Filter responses by `response_epoch <= end_epoch`.
10. At or after `end_epoch`, re-verify each response against snapshot state; exclude failures.
11. Apply latest-valid-response-wins per `(survey_ref, role, credential)`.
12. Produce per-role participation tallies and per-question abstain counts; weighting/aggregation is downstream and out of scope.
13. If the definition carries a `content_anchor`, fetch and hash-verify the external document to render presentation text; validation and tallying do not depend on it.

<div style="color:blue">

For a survey whose definition carries a personhood policy (key `9`) and lists role `4`, additionally:

14. Check that the policy names an accepted deployment: a trusted verifying key for `circuit_id`, one audited registry policy id `R` in all `issuer_ref` entries, and the reference verifier for `R` and that key as `verifier` ([Accepted deployments](#accepted-deployments)). If it does not, skip steps 15 to 18: the survey gets no personhood tally, and the tool says why.
15. Collect the survey's attestations: the `Attestation` entries whose survey reference is the survey's and whose issuer `(R, issuer)` is one of the policy's `issuer_ref` entries, found in the `reward` redeemers of withdrawals from the reward account of the policy's `verifier` (with each redeemer's index resolved in the ledger's order of the withdrawals; [Eligibility and the personhood tally](#eligibility-and-the-personhood-tally)), in transactions that follow the survey's definition in chain order and whose epoch is `<= end_epoch`. An attestation still counts if its registry entry has been closed since.
16. Optionally, as defence in depth, take for each attestation the reference input of its transaction that holds the issuer's NFT and check that its datum's key is a point of the curve not of small order and that its `(prf_base_x, prf_base_y)` equals `H(ipk)` ([Issuer registry](#issuer-registry)). The accepted registry guarantees both; a failure means that the deployment is not accepted after all (step 14).
17. For each nullifier, keep the latest attestation in chain order `(slot, tx_index_in_block, entry index)`; its `voter` is an eligible key.
18. Among the Keyholder responses kept in step 11, count those whose credential is `[0, kh]` with `kh` an eligible key. Report this personhood tally separately from the per-role tallies of step 12, together with the policy applied, how its deployment was accepted, and, for each `issuer_ref`, whether its issuer has authorized the entry ([Eligibility and the personhood tally](#eligibility-and-the-personhood-tally)).

</div>

## Rationale: How does this CIP achieve its goals?

The goal is a compact, deterministic, interoperable on-chain survey format that integrates naturally with existing Cardano infrastructure.

### Compact encoding, chunked text

Metadata is paid per byte and stored forever, so the encoding mirrors the ledger CDDL: integer keys, integer tags, raw byte hashes, avoiding the multiplied cost of text-based keys. Titles, descriptions, and prompts may exceed the 64-byte metadata text limit and therefore use chunked text (CIP-20 style); option labels stay plain `bounded_text` since they are typically short.

### Tagged sum types; custom type at tag 0

Each question type has distinct required fields; a tagged sum type makes invalid combinations unrepresentable (a single-choice question cannot carry numeric constraints), moving validation from prose into the data model. The custom (extension) type sits at the fixed tag `0` so appending built-in types at higher tags never disturbs the extension point. Points-allocation and rating earn their own tags because budget distribution and discrete rating scales are common polling needs the option-only types cannot express, keeping the method space aligned with other polling standards ([CIP-179 vs CIP-0191?](./cip-179-vs-cip-191.md)).

### Abstain by omission

Abstention is the most common non-answer, so it gets the zero-byte encoding; `required` lets authors force an explicit answer, and an explicit "Abstain" option remains available when authors want it counted as a selection.

### Off-chain content anchors

One `content_anchor` primitive (URI + `blake2b-256` hash) serves external presentation text, custom-method schemas, and voter rationales: small on-chain footprint, tamper-evident, and, for definitions, full on-chain validation and tally determinism are preserved because only presentation text moves off-chain.

### (TxId, index) references and batching

Survey references reuse the identification pattern of UTxOs and governance actions, which existing tooling already handles, and allow several definitions or responses per transaction, for fewer transactions, lower fees.

### Survey cancellation

A broken survey wastes respondent effort; cancellation (referencing the survey, proving the explicit `owner` credential) invalidates it without waiting for `end_epoch`.

### Explicit credential in response

Naming the responder's `credential` in the response removes ambiguity about which signer is the responder and supports native multisig in standalone surveys; verification rides on `required_signers` (or, when linked, `voting_procedures`).

### Multi-question surveys, partial responses, latest-wins

Grouping related questions in one survey shares the definition-level constraints (`eligible_roles`, `end_epoch`) and avoids transaction proliferation; partial responses cost respondents nothing since omissions are abstains tallied per question. Latest-valid-response-wins gives respondents a correction path before `end_epoch` while keeping tallies deterministic.

### Eligibility as a role set, weighting out of scope

_Who may respond_ (eligibility, which affects validation) and _how results are interpreted_ (weighting, which affects nothing the respondent signs) are separable concerns. Pairing each role with a weighting mode would conflate them, and any enumeration of modes (`CredentialBased` / `StakeBased` / `PledgeBased`, …) is inherently incomplete: it cannot express schemes such as quadratic voting. A plain role set keeps the definition honest about what the chain enforces, still gives UIs a key-selection hint, and lets any weighting scheme be applied downstream to the same recorded set.

### Governance action linkage

The action references the survey, not vice versa, avoiding circular dependencies. Linkage is discovery, never an eligibility gate: it advertises the survey, widening reach. The survey validates independently and runs to its own `end_epoch` regardless of when the action resolves. The vote binding stays optional, kept only as the one ledger-evaluated path for Plutus-script credentials; it lapses when the action stops being votable.

<div style="color:blue">

### Personhood eligibility without a new role or credential mechanism (PoP)

An initial evaluation of CIP-179 for proof of personhood [IOR memo] concluded that one-person-one-vote would need (1) a new role tag, since no existing role denotes a person; (2) a new mechanism for authenticating the voter, since mechanism A cannot verify a Plutus script and mechanism B serves only governance-linked surveys; and (3) anchoring the valid issuers of personhood credentials in the poll. This amendment needs only (3).

- **Credential proof and personhood eligibility are separate.** The respondent's credential is an ordinary payment key, proven by mechanism A like that of any Keyholder. Personhood is a property of that key, attested by a zero-knowledge proof that a Plutus script verifies in the same transaction: the ledger runs the script because the transaction withdraws from its reward account, and the script requires the key's signature. No new mechanism is needed (item 2). No new role is needed either (item 1): a role states which kind of credential may respond, persons respond with an existing kind, and personhood only narrows which Keyholder responses the personhood tally counts. CIP-179 already provides for such narrowing, since for Keyholders "Further eligibility (e.g. NFT ownership) is enforced off-chain". Here the evidence for that eligibility is checked on-chain by the ledger, and only its use in the tally is off-chain.
- **Key `9` anchors the issuers** (item 3) by naming registry entries, which the verifier reads as reference inputs.
- **The chain checks both hashed bases.** The circuit takes `H(ctx)` and `H(ipk)` as public inputs, and any base other than the true hash gives every holder further nullifiers ([Hint verification](#hint-verification), [Issuer registry](#issuer-registry)). Neither is therefore left to the prover or to tools: the verifier checks `H(ctx)` in every attestation, and the registry checks `H(ipk)` once per entry. Likewise the registry refuses issuer keys of small order, because the circuit takes only `ipk.x` and under the key with `ipk_x = 0` anyone could sign credentials ([Issuer registry](#issuer-registry)). Plutus has BLAKE2b-256 but neither BLAKE2b-512, which zkbk's hash to curve uses, nor Jubjub arithmetic; hence `hash_to_curve_b256`, and hints that let a script check it with integer arithmetic alone.
- **Tools check the deployment.** Nothing on-chain ties a survey to its verifier: the ledger runs whatever script a withdrawal names, and scripts cannot read the label `17` definition. The binding between key `9` and the audited scripts and verifying key is therefore checked by the tools that compute the tally ([Accepted deployments](#accepted-deployments)), just as CIP-179 tools already check roles and credentials against ledger state.
- **Compatibility.** A new role would make such surveys unusable for current tools (the decoder of the reference `cip-179` package rejects unknown roles), and a changed layout would need a new `spec_version`. Key `9` is an optional definition key, which decoders SHOULD ignore ([Encoding Conventions](#encoding-conventions)), so for decoders that follow this rule a personhood-gated survey remains an ordinary version-5 survey.
- **A key per person, not a shared script credential.** Using the verifier's script hash as the response credential would give every person's response the same credential, and deduplication by `(survey_ref, role, credential)` would collapse them into one. Keeping each person's own key as the credential leaves deduplication as it is.
- **No collision with message signing.** A "Mechanism C" based on CIP-8 message signatures, with new response keys 6 and 7, is being drafted separately for a later revision [Mechanism C draft]. This amendment adds no credential-proof mechanism and no response key.
- **Per-survey nullifiers and fresh keys.** Sybil resistance needs some linkability: [CGLMPS26] §5.3 shows that pseudonyms unlinkable in every setting cannot support a check that two attestations come from distinct people, and resolves this with contexts. Here the context is the survey, so the nullifier of a PRF key is stable within a survey, which limits each PRF key, and under the policy's Sybil model each person, to one counted response, and unrelated across surveys. A fresh key per survey and a relayer that pays the fee keep the rest of the transaction from linking a person's responses ([limitations](#personhood-eligibility-limitations-and-future-work)).
- **The latest attestation per nullifier wins.** Rebinding lets a person replace a lost or exposed response key during the survey while still counting once.

</div>

### Limitations and Future Extensions

### CIP-8 message-signing proof (and calidus support)

`required_signers` is ledger-enforced and simple, but only covers credentials that sign _transactions_. It cannot serve message-signing credential types, notably CIP-151 calidus hot keys, which would let SPOs respond without their cold credential. An optional CIP-8 (`COSE_Sign1`) proof mode would cover them and also allow third parties to batch-submit message-signed responses. Specifying it requires a design pass on: the signed payload (binding at least `survey_ref` against cross-survey replay, plus a per-response nonce), where the signature and recovered key live in the response, within-survey replay handling (the `(survey_ref, role, credential)` dedup helps), and how batched submission appears in the label `17` payload.

### Canonical tally interchange format

Tallies are derived independently from on-chain data and no tally artifact is committed, so no rigid normative schema is needed. Still, a _recommended, non-normative_ interchange shape for per-method tallies (option counts, numeric distributions, ranking first-preferences and pairwise matrices, points and rating aggregates, per-role and abstain breakdowns) would help independent tools confirm matching results on shared test vectors. Deferred to its own pass.

### Plutus script credentials

Key-based and native-script credentials are provable via `required_signers` in any survey. Plutus-script credentials are not. They need a redeemer, and metadata has none. So their only path is the optional governance-vote binding of a linked survey: Conway voters include Plutus script voters (tags 1 and 3), and the ledger evaluates the voting redeemer. This is the concrete reason the optional binding exists even though linkage itself is pure discovery. There is **no standalone path** for Plutus-script credentials today; a future version could define one.

<div style="color:blue">

### Personhood eligibility: limitations and future work (PoP)<a id="personhood-eligibility-limitations-and-future-work"></a>

- **Nullifiers count PRF keys, not people.** A person has one nullifier per survey for each PRF key certified by the accepted issuers ([Sybil model 0 and issuers](#sybil-model-0-and-issuers)). A person holding credentials with different PRF keys, from two accepted issuers or from one issuer that renewed or re-keyed them with a fresh key, therefore has several nullifiers per survey. `sybil_model` `0` assumes that this cannot happen. A person who uses one PRF key with several issuers keeps a single nullifier, but nothing obliges them to; deduplication across issuers that do not coordinate, for example through a pseudonym agreed between issuers, is future work, and so is recovery from a lost PRF key without double counting.
- **Issuer trust.** Sybil resistance is only as strong as the accepted issuers' validation of applicants and their adherence to the rules of [Sybil model 0 and issuers](#sybil-model-0-and-issuers). [CGLMPS26] §4 models the validation as a personhood attribute validation (PAV) oracle whose probability of wrongly accepting may grow with the adversary's spending. An adversary can target the weakest accepted issuer, and a dishonest issuer can issue any number of credentials. The policy makes this trust explicit for each survey. The reference implementation uses a mock issuer.
- **Deployment trust.** Tools recognize the verifier, the registry and the verifying key of a policy by hash ([Accepted deployments](#accepted-deployments)), so the guarantees hold only for audited scripts and a trustworthy setup. The reference scripts have not been audited, so no deployment is acceptable beyond demonstrations yet.
- **Registry entries are not bound to their issuers on-chain.** Anyone can register an entry that carries an issuer's key, or its twin ([Issuer registry](#issuer-registry)). Such an entry adds no nullifiers, but its `admin` can close it at any time, which stops new attestations under it in every survey that lists it, and would control its revocation root once revocation exists. The issuer's authorization in `info` is checked by tools and survey creators, not by the registry ([Issuer registry](#issuer-registry)).
- **Privacy.** A response with an attestation reveals the key hash `kh`, the answers (or, in a sealed survey, their ciphertext), the nullifier, the issuer entry and the day; the proof reveals nothing else about the credential. The main remaining link is the fee payer: if the person pays the fee from their own wallet, its inputs and change link their responses across surveys. In the intended flow a relayer builds and pays for the transaction and the person signs only as `kh` (CIP-30 `signTx` with `partialSign = true` [CIP-0030]); the relayer cannot alter the signed transaction, but it learns network-level data such as the person's IP address and the timing, and it chooses when, within the transaction's validity interval, to submit it ([Relayed responses](#relayed-responses)). A key SHOULD NOT be reused across surveys. Within one survey, a person's attestations share the nullifier and are linkable by design.
- **Trusted setup.** Groth16 needs a circuit-specific trusted setup, and whoever knows its trapdoor can forge attestations, for example with fresh nullifiers. The reference implementation runs a single-party setup with fresh randomness and discards the trapdoor, which is enough for a demonstration but not for a deployment; a deployment needs a multi-party ceremony. The test setup in zkbk uses a fixed seed, so its trapdoor can be recomputed (a forged proof has been demonstrated), and it must not be used. A survey's `circuit_id` names the verifying key it accepts, and tools accept only keys from setups they trust ([Accepted deployments](#accepted-deployments)).
- **No coercion resistance.** A person can prove how they responded, since they control `kh`, and could therefore sell their vote. Sealed responses delay disclosure but do not prevent this.
- **Version-5 tools.** Tools that implement only version 5 ignore key `9` and show the plain Keyholder count. That count includes responses from keys that were never attested and is not Sybil-resistant. A tool that validated definitions strictly against the version-5 CDDL would reject key `9`, since that CDDL's `survey_definition` map lists only keys 0 to 8; the rule that decoders SHOULD ignore unrecognized keys, and the version-5 JSON schemas, which allow additional keys, admit it.
- **Throughput.** Every attestation costs an on-chain Groth16 verification. In the reference implementation, with its real verifying key and proofs, a transaction with one attestation costs 3.07 × 10⁹ CPU steps at `H(ctx)` counter 2, 30.7 % of the per-transaction limit, measured on a complete script context with Aiken's PlutusV3 cost model (`python3 scripts/eval_ctx.py` in `onchain/`, recorded in [onchain/COSTS.md](onchain/COSTS.md)); the relayed vote transactions of the reference devnet runs carried 3.05 × 10⁹ to 3.08 × 10⁹ steps at counters 0 to 3 ([demo/README.md](demo/README.md)), about 9.6 × 10⁶ per skipped try. The verifier decompresses the verifying key once per transaction, so `n` attestations cost about `1.02 × 10⁹ + n × 2.03 × 10⁹` steps plus the skipped tries. Mainnet allows 10 × 10⁹ steps per transaction and 20 × 10⁹ per block, so at most 4 attestations fit in a transaction (9.21 × 10⁹ measured at counter 2; four fit while their counters sum to at most about 90) and about 8 in a block. With a block every 20 seconds on average, that is about 35,000 attestations a day if blocks carried nothing else. At mainnet prices the script execution fee of one attestation is 246,198 lovelace (about 0.25 ADA; counter 2); a whole relayed vote transaction with one attestation paid 0.54–0.55 ADA in fees on the reference devnet, whose fee parameters are the mainnet values that COSTS.md uses ([demo/README.md](demo/README.md)).
- **Hash-to-curve liveness.** The verifier and the registry stop after 32 failed tries of `hash_to_curve_b256`, and they cannot skip a try whose point is of small order without being `(0, ±1)` ([Hint verification](#hint-verification)). A survey whose context needs more than 32 failed tries (probability about 2⁻³³) or meets such a try (probability `3/q ≈ 2⁻²⁵³` per try) cannot be attested and has to be published again; an issuer key in the same situation cannot be registered, and its issuer has to choose another key (the reference implementation's key generation discards such keys).
- **Revocation** is not supported yet ([Validity window and lifecycle](#validity-window-and-lifecycle)).

</div>

## Path to Active

### Acceptance Criteria

- [ ] At least two independent tools can create survey definition payloads.
- [ ] At least two independent tools can ingest survey responses and produce matching tallies for shared test vectors.
- [ ] At least one governance-facing tool implements governance action linkage.
- [x] Label `17` is registered in `CIP-0010/registry.json`.
- [ ] At least one cooperative test demonstrates cross-tool interoperability (survey created by one tool, tallied by another).

### Implementation Plan<span style="color:blue"> (PoP)<a id="implementation-plan"></a></span>

- [ ] Finalize CIP text from PR review feedback.
- [ ] Publish reference test vectors and validation notes.
- [x] Implement end-to-end survey creation + response + tally in at least one toolchain.
  - [x] Civitas Explorer — surveys live on Cardano mainnet (https://www.civitasexplorer.com/surveys).
- [ ] Document interoperability results and edge-case handling.
- [ ] <span style="color:blue">Personhood amendment (key `9`): a reference implementation as a proof of concept (TRL 3) in the repository that accompanies this document, with a Rust prover, command-line tool and tally built on [zkbk], the Aiken validators `issuer_registry` and `pop_attest`, and a local devnet demonstration, all following [docs/SPEC.md](docs/SPEC.md). Not audited; the issuer is a mock.</span>
- [ ] <span style="color:blue">Personhood amendment: an audit of the reference scripts, a multi-party setup ceremony for the attestation circuit, and a published list of the resulting accepted deployments, with their script hashes and `circuit_id` ([Accepted deployments](#accepted-deployments)).</span>

## Versioning

### Version granularity

A single integer `spec_version` suffices: the integer-keyed top-level maps already absorb backward-compatible additions (new optional field at a new key; decoders ignore unrecognized keys), and any breaking change increments the version and defines the new layout. A finer scheme (e.g. `[major, minor]`) could be adopted if needed.

### Version history

Version 2 (breaking, over v1): integer keys and enum values replace string-based encoding (64-byte text limit, per-byte cost); ranking question type added; `(TxId, index)` survey references enable batching; cancellation payload added; credential proof moves from explicit hex inclusion to `required_signers` / native-script satisfaction.

Version 3 (breaking, over v2): `submission_mode` added to `survey_definition` (`[0]` public, `[1, chain_hash, round, padding_size]` sealed), enabling sealed responses via timelock encryption (Drand `tlock`), delayed reveal, not permanent secrecy; definition fields reordered so the variable-length `questions` array comes last; `spec_version` restored as the first element of `survey_response`.

Version 4 (breaking, over v3):

- **Question tags renumbered; custom moves to tag 0** (stable extension point; built-ins follow at 1–6).
- **Two new question types:** `points_allocation` (tag 5) and `rating` (tag 6, numeric grid or ordered text labels, always integer-encoded).
- **`min` constraints added** to multi-select (`min_selections`, may be `0`: a present empty selection is a counted "none selected") and ranking (`min_ranked >= 1`).
- **Per-question `required` flag** (optional trailing uint `flag`, `1` = true, default false) forcing an explicit answer.
- **Abstain by omission**: an answerless question is an abstain; present empty multi-select answers are valid only when `min_selections = 0` and mean "none selected".
- **`role_weighting` → `eligible_roles`; weighting modes removed** (purely interpretive, inexpressive enumeration, same set re-talliable under any rule); new `Owner` role added.
- **`content_anchor` primitive** introduced for external presentation text, custom-method schemas, and voter rationales.
- **Method Identifier Registry** added (URNs off-chain only); `single-choice`/`multi-select`/`numeric-range` URNs bumped to `:v2`, the rest start at `:v1`.
- **Top-level records become integer-keyed maps** (Conway `transaction_body` pattern) for renumbering-free future fields; nested tagged unions stay positional.
- **Governance linkage decoupled from eligibility**: all `eligible_roles` may respond to a linked survey (previously only `{DRep, SPO, CC}`, each required to cast a governance vote); the `voting_procedures` vote becomes an optional binding, retained as the only ledger-evaluated path for Plutus-script credentials.

Version 5 (breaking, over v4):

- **Governance linkage generalized to any action type** (previously Info Actions only); the mechanism-B vote binding is available only while the action is votable (ledger-enforced) and becomes purely additive — a non-qualifying `voting_procedures` entry is not a binding and never invalidates (previously a present-but-failing binding invalidated the response).
- **Linkage carried inside the CIP-108 `body`** as a namespaced `cip179` object (was a bare top-level object) with required `@context` terms; `kind` shortened to `"survey-link"`.
- **Rating questions gain a mandatory `require_all` flag** (before the optional `required`): when set, a present answer MUST rate every option. Answer encoding unchanged.
- **Sealed response serialization tightened** (clarification): tlock plaintext is canonical CBOR of `[+ answer_item]` padded to `padding_size`; ciphertext is raw de-armored bytes, not armored text.
- **Role 4 renamed `Owner` → `Keyholder`** (prose only; the role tag stays `4` and all encodings are unchanged): removes the collision with the definition's `owner` (the cancellation authority) and the misleading implication of survey ownership — the role denotes control of any plain payment/spending credential, requiring no registration or on-chain activity.

<div style="color:blue">

### Personhood amendment and `spec_version` (PoP)

The personhood amendment is backward compatible and leaves `spec_version` at `5`. It adds one optional survey-definition key (`9`) and no response key, role, payload type or credential-proof mechanism. That is the case covered by this CIP's own rule ([Version granularity](#version-granularity)): "the integer-keyed top-level maps already absorb backward-compatible additions (new optional field at a new key; decoders ignore unrecognized keys), and any breaking change increments the version and defines the new layout." A version-5 tool that ignores key `9` still validates and tallies every response exactly as before; only the personhood tally, a downstream rule, depends on key `9`. The rule that payloads of transactions included with `is_valid = false` are ignored ([Overview](#overview)) is a clarification: such metadata never took effect, and indexers built on cardano-db-sync already omit it. So is the advice on the timing and anchor of a linking proposal ([Epoch Semantics](#epoch-semantics)). The rules that a transaction whose validity a tool cannot establish is left out, and that label `17` metadata taken from an indexer must reproduce the transaction's `auxiliary_data_hash` ([Overview](#overview)), are new requirements on every tool, for every payload type. They change no encoding; a tool that cannot meet them leaves the transaction or payload out and reports its result as incomplete.

</div>

<div style="color:blue">

## References (PoP)

- **[CGLMPS26]** A. R. Choudhuri, S. Garg, K. Lee, H. Montgomery, G. V. Policharla, R. Sinha. *A Cryptographic Framework for Proof of Personhood.* Cryptology ePrint Archive, Paper 2026/333. <https://eprint.iacr.org/2026/333>
- **[zkbk]** zkbk, the implementation of [CGLMPS26]: <https://github.com/LF-Decentralized-Trust-labs/zkbk>. The reference implementation of this amendment builds on the fork <https://github.com/etairi/zkbk>, branch `bls12-381-credentials` (commit `6b52cb5`), crate `fp-snark`.
- **[SPEC]** Personhood-gated CIP-179 surveys: protocol specification (PoC v1.2), [docs/SPEC.md](docs/SPEC.md). Normative for the reference implementation; it also fixes the credential schema, the issuance messages and the circuit, which this document leaves to issuers and to the verifying key named by `circuit_id`.
- **[CP92]** D. Chaum, T. P. Pedersen. *Wallet Databases with Observers.* CRYPTO 1992.
- **[Gro16]** J. Groth. On the size of pairing-based non-interactive arguments. EUROCRYPT 2016, pp. 305–326.
- **[CIP-0381]** Plutus support for Pairings over BLS12-381. <https://github.com/cardano-foundation/CIPs/tree/master/CIP-0381>
- **[CIP-0030]** Cardano dApp-Wallet Web Bridge (`api.signTx` with `partialSign`). <https://github.com/cardano-foundation/CIPs/tree/master/CIP-0030>
- **[RFC 7693]** M-J. Saarinen, J-P. Aumasson. *The BLAKE2 Cryptographic Hash and Message Authentication Code (MAC).* RFC 7693, 2015. <https://www.rfc-editor.org/rfc/rfc7693>
- **[Mechanism C draft]** M. Pizenberg. Fee-sponsored batched voting via message-signed responses (discussion draft). <https://gist.github.com/mpizenberg/87dd4f27b0bfbcccc186f383909210be>
- **[IOR memo]** F. Miller, R. Willis, P. Krogulski, D. Stanko, K.-E. Ølmheim, J. Diaz Vico. *Proof of Personhood for Cardano Governance*, research memo (draft, external), v0.2, 2026-07-15.

</div>

## Copyright

This CIP is licensed under [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/legalcode).
