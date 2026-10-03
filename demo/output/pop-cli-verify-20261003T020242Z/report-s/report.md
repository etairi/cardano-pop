# CIP-179 survey report: Treasury withdrawal for the Ekklesia tooling

- Survey: `1790cd68af9b47dc6a24eaea0ceb1e18be2d84b758f1d4f80eb9584faacdf8a0#0`
- Status: **Final**
- Network: Yaci DevKit devnet, network magic 42, system start 2026-10-03T01​:47​:48Z, tip block 3310 \(slot 3312\)
- Generated: 2026-10-03T02​:43​:01Z
- Current epoch: 11
- End epoch: 10 (inclusive)
- Role re-verification epoch: 10
- Eligible roles: DRep (0), Keyholder (4)
- Submission mode: public
- Owner: `key:caa1ed1904d77275ac4eb41ac28a0750793034b92543abcc14055e91`

> One-person-one-vote signal on the linked Info action. Persons answer as Keyholders with a personhood attestation; DReps answer as DReps.
- Definition tx: `1790cd68af9b47dc6a24eaea0ceb1e18be2d84b758f1d4f80eb9584faacdf8a0` (slot 1203, epoch 4, index 0)

## Questions

| # | Type | Prompt | Required | Constraints |
|---:|---|---|---|---|
| 0 | single-choice | Do you support the proposal? | yes | choose 1 of 3 |
| 1 | rating | Rate the proposal | no | rate options on \[1, 5\] |

## Governance linkage

| Action | Expiry epoch | Attached | Reason |
|---|---:|---|---|
| `af776ae0e653abe9f40521a1ae6a8dab532fe13eae38ffcb489b36c863c6a396#0` | 10 | yes |  |

## Results by role (CIP-179 v5)

### DRep (0) — 2 counted response(s)

#### Q0 · single-choice · Do you support the proposal?

Answered 2 · abstained 0

| Option | Count | Share of answered |
|---|---:|---:|
| 0: Yes | 1 | 50.0% |
| 1: No | 1 | 50.0% |
| 2: Abstain | 0 | 0.0% |

#### Q1 · rating · Rate the proposal

Answered 0 · abstained 2

| Option | Raters | Sum | Mean |
|---|---:|---:|---:|
| 0: Urgency | 0 | 0 | – |
| 1: Impact | 0 | 0 | – |

### Keyholder (4) — 4 counted response(s)

#### Q0 · single-choice · Do you support the proposal?

Answered 4 · abstained 0

| Option | Count | Share of answered |
|---|---:|---:|
| 0: Yes | 2 | 50.0% |
| 1: No | 2 | 50.0% |
| 2: Abstain | 0 | 0.0% |

#### Q1 · rating · Rate the proposal

Answered 1 · abstained 3

| Option | Raters | Sum | Mean |
|---|---:|---:|---:|
| 0: Urgency | 1 | 3 | 3 |
| 1: Impact | 1 | 3 | 3 |

## Personhood tally (SPEC §8)

- Status: **applied**
- SPEC §8 eligibility rule, downstream of CIP-179: at most one counted Keyholder response per attested key and one key per nullifier. A nullifier stands for one PRF key; under sybil\_model 0 the accepted issuers jointly certify at most one PRF key per person \(renewals re-certify the same P\_U\), so it stands for one person. Not a result produced or sanctioned by CIP-179.
- Accepted deployment (tally configuration): verifier `9c5d74e91f3898da67424bc58ee04b8a0fc4d09fd2e8864d68de8b3f`, circuit id `36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c`, registry policy `816ba1013f8fab47698c4698e962254ac38a332d0c29368ad58a1d07`
- Verifier script: `9c5d74e91f3898da67424bc58ee04b8a0fc4d09fd2e8864d68de8b3f`
- Circuit id: `36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c`
- Sybil model: 0
- Listed issuer: `816ba1013f8fab47698c4698e962254ac38a332d0c29368ad58a1d07.eff37d92260b7f547a201591bc8c2b887834eedd73c3c1c45470e43c88e76414`
- Attestations: 4 seen, 4 accepted · persons (nullifiers): 3 · eligible keys: 3 · counted responses: **3**

### Per issuer

| Issuer | Authorization | Issuer key (ipk_x) | Attestations | Persons | Eligible keys | Counted responses |
|---|---|---|---:|---:|---:|---:|
| `816ba1013f…e76414` | authorized | `24eae703da…b87e14` | 4 | 3 | 3 | 3 |

### Results, one response per attested key

#### Q0 · single-choice · Do you support the proposal?

Answered 3 · abstained 0

| Option | Count | Share of answered |
|---|---:|---:|
| 0: Yes | 2 | 66.7% |
| 1: No | 1 | 33.3% |
| 2: Abstain | 0 | 0.0% |

#### Q1 · rating · Rate the proposal

Answered 1 · abstained 2

| Option | Raters | Sum | Mean |
|---|---:|---:|---:|
| 0: Urgency | 1 | 3 | 3 |
| 1: Impact | 1 | 3 | 3 |

### Attestation audit

| Tx / entry | Slot | Epoch | Nullifier | Key | Issuer | Status |
|---|---:|---:|---|---|---|---|
| `d710db642e…98a3c9`/0 | 1221 | 4 | `29259b7b6f…cfc7e8` | `43111e4234…f31d10` | `816ba1013f…e76414` | superseded by `f3e07963d4…8c7e43`/0 |
| `1453a63e0f…a724b3`/0 | 1231 | 4 | `24a6f47cd5…49e00c` | `10ca3771c9…b21a2c` | `816ba1013f…e76414` | binding |
| `d3a751e620…fb8088`/0 | 1241 | 4 | `2ffffb6224…956832` | `8b28013a57…f6157d` | `816ba1013f…e76414` | binding |
| `f3e07963d4…8c7e43`/0 | 1258 | 4 | `29259b7b6f…cfc7e8` | `2159e93325…bae91f` | `816ba1013f…e76414` | binding |

## Stake-weighted DRep votes on the linked Info action (ledger)

- Action `af776ae0e653abe9f40521a1ae6a8dab532fe13eae38ffcb489b36c863c6a396#0`: proposed in epoch 4, expires after epoch 10; survey attached.
- Voting power: Yaci Store `/governance-state/dreps` (current epoch); node distribution agrees.

| Vote | DReps | Voting power (ADA) |
|---|---:|---:|
| yes | 1 | 4995.616726 (71.5%) |
| no | 1 | 1995.617078 (28.5%) |
| abstain | 0 | 0.000000 (0.0%) |

| DRep | Vote | Tx | Voting power (ADA, Yaci) | Node distribution (ADA) |
|---|---|---|---:|---:|
| `key:c15cc8d7fe050e92582771f1bf0e300d826d73029d4620adf7a83e47` | no | `972ca784c7f4c152` | 1995.617078 | 1995.617078 |
| `key:d98690c74e26410542052b0978d1d51e13da5ffb7f232807aeae151b` | yes | `cb2ff505685cebb7` | 4995.616726 | 4995.616726 |

Anchors examined:

- `cc2232b450e358989a13da26229815607cc264e8ffcce7e1999f51fae67fe311#0` (protocolParametersUpdate): https://devkit.yaci.xyz/plutus-costmodel-update.json — not fetched: unsupported anchor URL scheme (only file:// and http://): https://devkit.yaci.xyz/plutus-costmodel-update.json
- `b7eaff9b69a8a3e8119ecd4e3da0928c9265a756976069df92a531c8a4faaaf4#0` (information): http://127.0.0.1:41180/grief.jsonld — no survey link: missing CIP-108 body
- `af776ae0e653abe9f40521a1ae6a8dab532fe13eae38ffcb489b36c863c6a396#0` (information): http://127.0.0.1:41179/info-409f9091c3a19137.jsonld — links this survey (document from the local anchor store, matched by hash)

## Excluded responses

superseded: 1

| Tx / # | Slot | Epoch | Role | Credential | Reason |
|---|---:|---:|---|---|---|
| `d710db642e…98a3c9`/0 | 1221 | 4 | Keyholder | `key:43111e42…1d10` | superseded by ba87acc2ef644fd0e94ef6510ebe5a7e602782c6cb355444151815dacd407f7a/0 |

## Audit (every response naming the survey, chain order)

| Tx / # | Slot | Epoch | Role | Credential | Status | Proof | Personhood |
|---|---:|---:|---|---|---|---|---|
| `d710db642e…98a3c9`/0 | 1221 | 4 | Keyholder | `key:43111e42…1d10` | excluded: superseded by ba87acc2ef644fd0e94ef6510ebe5a7e602782c6cb355444151815dacd407f7a/0 | A \(required\_signers\) | – |
| `1453a63e0f…a724b3`/0 | 1231 | 4 | Keyholder | `key:10ca3771…1a2c` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `d3a751e620…fb8088`/0 | 1241 | 4 | Keyholder | `key:8b28013a…157d` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `cb2ff50568…f4d2b9`/0 | 1244 | 4 | DRep | `key:d98690c7…151b` | counted | B \(vote on af776ae0e653abe9f40521a1ae6a8dab532fe13eae38ffcb489b36c863c6a396\#0\) | – |
| `972ca784c7…27d4bb`/0 | 1246 | 4 | DRep | `key:c15cc8d7…3e47` | counted | B \(vote on af776ae0e653abe9f40521a1ae6a8dab532fe13eae38ffcb489b36c863c6a396\#0\) | – |
| `ba87acc2ef…407f7a`/0 | 1248 | 4 | Keyholder | `key:43111e42…1d10` | counted | A \(required\_signers\) | attestation superseded |
| `f3e07963d4…8c7e43`/0 | 1258 | 4 | Keyholder | `key:2159e933…e91f` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |

## Rules applied

1. payload: label-17 metadata of transactions with is\_valid = true only; a batched payload is decoded item by item, each item keeping its on-chain position as survey\_index / response\_index \(CIP-179 'Multiple responses MAY be batched ... each is validated independently'\); label-17 data nested deeper than this implementation's limit \(512 levels; not a CIP-179 rule\) is listed as ignored, never counted
2. definition: decodes, passes semantic validation \(spec\_version 5, non-empty eligible\_roles, at least one question, in-bounds constraints\), its transaction proves the owner credential by mechanism A, and end\_epoch &gt; the defining transaction's epoch \(README 'Survey Definition', 'Epoch Semantics'\)
3. cancellation: takes effect iff the cancelling transaction proves the owner credential by mechanism A, comes after the definition in chain order \(slot, tx\_index\), since each cancellation 'MUST resolve to a previously published survey definition', and its epoch &lt;= end\_epoch; a cancelled survey is not tallied \(README 'Survey Cancellation'\)
4. linkage: a governance action supplied by the ledger view is attached iff its expiry epoch \(proposal epoch + govActionLifetime\) equals end\_epoch \(README 'Governance Action Linkage'\)
5. window: a response counts only if its transaction is in the definition's block or a later one \(slot &gt;= definition slot\), an interpretation shared with the reference implementation \(Tessera cip-179 'window'\); v5 itself only forbids a response naming its own transaction. Cancellations follow the stricter chain-order rule above, and so do personhood attestations \(below\)
6. status: Final once the current epoch is past end\_epoch \(end\_epoch is inclusive\), Provisional before; the current epoch is taken to be at least the epoch of the latest input transaction
7. response: survey\_ref resolves and is not the response's own transaction; epoch &lt;= end\_epoch; passes answer validation \(eligible role, matching spec\_version and submission mode, unique question indices, matching tags, per-type constraints, required questions answered\)
8. credential: mechanism B \(a voting\_procedures entry by the same credential, on an attached linked action, with the voter-tag role equal to the claimed role\) or mechanism A \(key hash in required\_signers, or a witnessed / resolved native script satisfied by required\_signers\); a non-binding vote never invalidates
9. role: DRep, SPO, CC and Stakeholder membership is validated against the ledger view at the response epoch and at the snapshot epoch \(end\_epoch once closed; the current epoch while open\); unknown membership is not validated; Keyholder needs no ledger state
10. dedup: among valid responses, the latest per \(survey\_ref, role, credential\) in chain order \(slot, tx\_index, response\_index\) is counted
11. encoding: record map keys that are not unsigned integers, or not in ascending order, are reported as warnings and never invalidate \(README 'Encoding Conventions'\)
12. personhood deployment \(SPEC §8, downstream of CIP-179\): key 9 is applied only if it is well formed, Keyholder is eligible, sybil\_model is 0, and it names the accepted deployment configured for this tally: script\_hash = the accepted verifier \(pop\_attest applied to \(R, VK\)\), circuit\_id = circuit\_id\(VK\), and every issuer\_ref has registry policy id R, where the operator derives the three hashes from a trusted verifying key VK, the published pop\_attest template and the hash R of the published issuer\_registry. Otherwise, and whenever no deployment is configured \(fail closed\), personhood is not applicable and no personhood tally is shown; the CIP-179 tally is unaffected
13. personhood attestations \(SPEC §8.2\): an attestation is a pop\_attest withdraw-redeemer entry of a valid transaction that comes after the survey definition in chain order \(slot, tx\_index\), names the survey, the accepted verifier and a listed issuer entry, and is in an epoch &lt;= end\_epoch; it may come before or after the response. The entry need not exist at tally time: attestations made under an entry that was closed later keep counting \(a closed entry's NFT is burned, so it cannot back new ones\)
14. personhood binding \(SPEC §8.3-8.4\): for each nullifier the latest attestation in chain order \(slot, tx\_index, entry\_index\) binds its voter key; a counted Keyholder response \[0, kh\] counts in the personhood tally iff kh is bound, so each nullifier contributes at most one counted response
15. sybil\_model 0 \(SPEC §3.1, §7\): the accepted issuers jointly certify at most one PRF key per person, and renewals re-certify the same P\_U \(so the same K and the same nullifiers\); under it a nullifier stands for one person. Issuer mis-issuance, and a person holding credentials with different PRF keys from two accepted issuers, are outside the model
16. issuer entries \(SPEC §8.5\): for each listed registry entry the report shows whether its datum's info carries a valid authorization signature by its issuer key, as checked by the data source \(authorized, unauthorized or unknown\). An unauthorized or unknown entry still counts, because the registry enforces prf\_base = H\(ipk\) at registration, but carries a warning: survey creators SHOULD list only authorized entries. An entry whose ipk\_x is 0 \(the identity key, under which anyone can forge issuer signatures\) is flagged as well; it counts all the same
