# CIP-179 survey report: Should Cardano fund a personhood pilot?

- Survey: `2c3ae0fdfa1aef79f1954195fa04618ed04c522d0aa147d5f4de8afe1c0f51d6#0`
- Status: **Provisional**
- Network: Yaci DevKit devnet, network magic 42, system start 2026-10-03T04​:37​:09Z, tip block 1213 \(slot 1214\)
- Generated: 2026-10-03T04​:57​:24Z
- Current epoch: 4
- End epoch: 9 (inclusive)
- Role re-verification epoch: 4
- Eligible roles: DRep (0), Keyholder (4)
- Submission mode: public
- Owner: `key:fffb8c3e7c32e3b6d8553335b23431bd636457bf1b3b8fbc72638f1b`

> A personhood-weighted signal that runs alongside the stake-weighted DRep vote on the linked Info action. Persons answer as Keyholders with a zero-knowledge personhood attestation \(one counted response per person\); DReps answer as DReps.
- Definition tx: `2c3ae0fdfa1aef79f1954195fa04618ed04c522d0aa147d5f4de8afe1c0f51d6` (slot 963, epoch 3, index 0)

## Notes

- Provisional: the current epoch 4 is not past end\_epoch 9; responses may still arrive and roles were re-verified at epoch 4.

## Questions

| # | Type | Prompt | Required | Constraints |
|---:|---|---|---|---|
| 0 | single-choice | Should Cardano fund a personhood pilot? | yes | choose 1 of 3 |

## Governance linkage

| Action | Expiry epoch | Attached | Reason |
|---|---:|---|---|
| `d1f47cf731e97b21fefc9232cb44dff5c85d6da0c6097a25359f15dc7b71f21e#0` | 9 | yes |  |

## Results by role (CIP-179 v5)

### DRep (0) — 2 counted response(s)

#### Q0 · single-choice · Should Cardano fund a personhood pilot?

Answered 2 · abstained 0

| Option | Count | Share of answered |
|---|---:|---:|
| 0: Yes | 1 | 50.0% |
| 1: No | 1 | 50.0% |
| 2: Abstain | 0 | 0.0% |

### Keyholder (4) — 8 counted response(s)

#### Q0 · single-choice · Should Cardano fund a personhood pilot?

Answered 8 · abstained 0

| Option | Count | Share of answered |
|---|---:|---:|
| 0: Yes | 4 | 50.0% |
| 1: No | 4 | 50.0% |
| 2: Abstain | 0 | 0.0% |

## Personhood tally (SPEC §8)

- Status: **applied**
- SPEC §8 eligibility rule, downstream of CIP-179: at most one counted Keyholder response per attested key and one key per nullifier. A nullifier stands for one PRF key; under sybil\_model 0 the accepted issuers jointly certify at most one PRF key per person \(renewals re-certify the same P\_U\), so it stands for one person. Not a result produced or sanctioned by CIP-179.
- Accepted deployment (tally configuration): verifier `9c5d74e91f3898da67424bc58ee04b8a0fc4d09fd2e8864d68de8b3f`, circuit id `36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c`, registry policy `816ba1013f8fab47698c4698e962254ac38a332d0c29368ad58a1d07`
- Verifier script: `9c5d74e91f3898da67424bc58ee04b8a0fc4d09fd2e8864d68de8b3f`
- Circuit id: `36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c`
- Sybil model: 0
- Listed issuer: `816ba1013f8fab47698c4698e962254ac38a332d0c29368ad58a1d07.c32fb90b16048377ac8b84531ee43473a947c7c92c03938ac7ac433ad9429774`
- Attestations: 9 seen, 7 accepted · persons (nullifiers): 5 · eligible keys: 5 · counted responses: **5**

### Per issuer

| Issuer | Authorization | Issuer key (ipk_x) | Attestations | Persons | Eligible keys | Counted responses |
|---|---|---|---:|---:|---:|---:|
| `816ba1013f…429774` | authorized | `344039e00b…e1367b` | 7 | 5 | 5 | 5 |

### Results, one response per attested key

#### Q0 · single-choice · Should Cardano fund a personhood pilot?

Answered 5 · abstained 0

| Option | Count | Share of answered |
|---|---:|---:|
| 0: Yes | 3 | 60.0% |
| 1: No | 2 | 40.0% |
| 2: Abstain | 0 | 0.0% |

### Attestation audit

| Tx / entry | Slot | Epoch | Nullifier | Key | Issuer | Status |
|---|---:|---:|---|---|---|---|
| `fc232f7262…edbff2`/0 | 982 | 3 | `0179125c73…bf13f6` | `cdbd6dd397…a5307f` | `816ba1013f…429774` | binding |
| `e9d4967e7d…d6389d`/0 | 992 | 3 | `47877f6b3d…ff54ce` | `1261ebe755…28a970` | `816ba1013f…429774` | superseded by `38ada39b63…535ec6`/0 |
| `ad4a6fd286…70de95`/0 | 1001 | 3 | `085e157b5b…ace8cb` | `bc05e69fd0…7d2e4a` | `816ba1013f…429774` | binding |
| `62aacc017b…bf6c1c`/0 | 1010 | 3 | `2c26754688…dc6f77` | `64e8c86f5d…799830` | `816ba1013f…429774` | binding |
| `622279e530…bc153c`/0 | 1020 | 3 | `6d642faee3…bd928f` | `c27b404927…124e93` | `816ba1013f…429774` | superseded by `8efa93f84f…184abf`/0 |
| `38ada39b63…535ec6`/0 | 1032 | 3 | `47877f6b3d…ff54ce` | `f6baa79a36…c7fbc6` | `816ba1013f…429774` | binding |
| `8efa93f84f…184abf`/0 | 1049 | 3 | `6d642faee3…bd928f` | `b7025a90bc…a0f061` | `816ba1013f…429774` | binding |
| `1dd6a8e2da…3f0277`/0 | 1059 | 3 | `2c26754688…dc6f77` | `237ab2fc5c…223615` | `816ba1013f…429774` | ignored: transaction is_valid = false |
| `1dd6a8e2da…3f0277`/1 | 1059 | 3 | `085e157b5b…ace8cb` | `bc05e69fd0…7d2e4a` | `816ba1013f…429774` | ignored: transaction is_valid = false |

## Stake-weighted DRep votes on the linked Info action (ledger)

- Action `d1f47cf731e97b21fefc9232cb44dff5c85d6da0c6097a25359f15dc7b71f21e#0`: proposed in epoch 3, expires after epoch 9; survey attached.
- Voting power: node: cardano-cli query drep-stake-distribution, epoch 4; Yaci Store `/governance-state/dreps` agrees.

| Vote | DReps | Voting power (ADA) |
|---|---:|---:|
| yes | 1 | 295.616902 (3.2%) |
| no | 1 | 8995.616550 (96.8%) |
| abstain | 0 | 0.000000 (0.0%) |

| DRep | Vote | Tx | Voting power (ADA, node) | Yaci Store (ADA) |
|---|---|---|---:|---:|
| `key:03e4cae4e15632b2c361a8259232be35e1497aec3925f63974408e3d` | yes | `f380010adf194326` | 295.616902 | 295.616902 |
| `key:c20446e8ae0b34627972938ccef532698434668811a33cf4a27018d6` | no | `3515934f678e0d15` | 8995.616550 | 8995.616550 |

Anchors examined:

- `cc2232b450e358989a13da26229815607cc264e8ffcce7e1999f51fae67fe311#0` (protocolParametersUpdate): https://devkit.yaci.xyz/plutus-costmodel-update.json — not fetched: cannot attach to this survey (the action expires after epoch 6, the survey's end_epoch is 9)
- `d1f47cf731e97b21fefc9232cb44dff5c85d6da0c6097a25359f15dc7b71f21e#0` (information): http://127.0.0.1:41179/info-91ed54bdb2db3ac3.jsonld — links this survey (document from the local anchor store, matched by hash)

## Excluded responses

superseded: 1

| Tx / # | Slot | Epoch | Role | Credential | Reason |
|---|---:|---:|---|---|---|
| `fc232f7262…edbff2`/0 | 982 | 3 | Keyholder | `key:cdbd6dd3…307f` | superseded by ff62f4e0693fc6d51fdaf3596af200a7666aed0f47a8d85f434b8081774f04da/0 |

## Audit (every response naming the survey, chain order)

| Tx / # | Slot | Epoch | Role | Credential | Status | Proof | Personhood |
|---|---:|---:|---|---|---|---|---|
| `3515934f67…cd5e22`/0 | 970 | 3 | DRep | `key:c20446e8…18d6` | counted | B \(vote on d1f47cf731e97b21fefc9232cb44dff5c85d6da0c6097a25359f15dc7b71f21e\#0\) | – |
| `f380010adf…70295f`/0 | 972 | 3 | DRep | `key:03e4cae4…8e3d` | counted | B \(vote on d1f47cf731e97b21fefc9232cb44dff5c85d6da0c6097a25359f15dc7b71f21e\#0\) | – |
| `fc232f7262…edbff2`/0 | 982 | 3 | Keyholder | `key:cdbd6dd3…307f` | excluded: superseded by ff62f4e0693fc6d51fdaf3596af200a7666aed0f47a8d85f434b8081774f04da/0 | A \(required\_signers\) | – |
| `e9d4967e7d…d6389d`/0 | 992 | 3 | Keyholder | `key:1261ebe7…a970` | counted | A \(required\_signers\) | attestation superseded |
| `ad4a6fd286…70de95`/0 | 1001 | 3 | Keyholder | `key:bc05e69f…2e4a` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `62aacc017b…bf6c1c`/0 | 1010 | 3 | Keyholder | `key:64e8c86f…9830` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `622279e530…bc153c`/0 | 1020 | 3 | Keyholder | `key:c27b4049…4e93` | counted | A \(required\_signers\) | attestation superseded |
| `ff62f4e069…4f04da`/0 | 1023 | 3 | Keyholder | `key:cdbd6dd3…307f` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `38ada39b63…535ec6`/0 | 1032 | 3 | Keyholder | `key:f6baa79a…fbc6` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `f7b57f9401…7dfecf`/0 | 1036 | 3 | Keyholder | `key:dd3c56f7…9891` | counted | A \(required\_signers\) | not attested |
| `8efa93f84f…184abf`/0 | 1049 | 3 | Keyholder | `key:b7025a90…f061` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |

## Ignored transactions

- `1dd6a8e2daeae547213af0daf78312b1427ee3d336aba068dab133108e3f0277` (slot 1059): is\_valid = false: label-17 metadata and redeemers of a failed transaction are ignored \(SPEC §8.1\)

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
