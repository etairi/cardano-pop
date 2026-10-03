# CIP-179 survey report: Should Cardano fund a personhood pilot?

- Survey: `95ff3aa77d3988a017549b5615140f34fbea6bcb53d017493b4d2ad22205e422#0`
- Status: **Provisional**
- Network: Yaci DevKit devnet, network magic 42, system start 2026-10-03T03​:33​:51Z, tip block 1200 \(slot 1201\)
- Generated: 2026-10-03T03​:53​:53Z
- Current epoch: 4
- End epoch: 9 (inclusive)
- Role re-verification epoch: 4
- Eligible roles: DRep (0), Keyholder (4)
- Submission mode: public
- Owner: `key:6d4db5f7148e4deca7f66914be223ade024c015465809ba3a2e1306c`

> A personhood-weighted signal that runs alongside the stake-weighted DRep vote on the linked Info action. Persons answer as Keyholders with a zero-knowledge personhood attestation \(one counted response per person\); DReps answer as DReps.
- Definition tx: `95ff3aa77d3988a017549b5615140f34fbea6bcb53d017493b4d2ad22205e422` (slot 964, epoch 3, index 0)

## Notes

- Provisional: the current epoch 4 is not past end\_epoch 9; responses may still arrive and roles were re-verified at epoch 4.

## Questions

| # | Type | Prompt | Required | Constraints |
|---:|---|---|---|---|
| 0 | single-choice | Should Cardano fund a personhood pilot? | yes | choose 1 of 3 |

## Governance linkage

| Action | Expiry epoch | Attached | Reason |
|---|---:|---|---|
| `0fdcd017c762f88eeb9c001e60f0e3361084ac514f99aabbdce6f68ace55c0d6#0` | 9 | yes |  |

## Results by role (CIP-179 v5)

### DRep (0) — 2 counted response(s)

#### Q0 · single-choice · Should Cardano fund a personhood pilot?

Answered 2 · abstained 0

| Option | Count | Share of answered |
|---|---:|---:|
| 0: Yes | 1 | 50.0% |
| 1: No | 1 | 50.0% |
| 2: Abstain | 0 | 0.0% |

### Keyholder (4) — 7 counted response(s)

#### Q0 · single-choice · Should Cardano fund a personhood pilot?

Answered 7 · abstained 0

| Option | Count | Share of answered |
|---|---:|---:|
| 0: Yes | 4 | 57.1% |
| 1: No | 3 | 42.9% |
| 2: Abstain | 0 | 0.0% |

## Personhood tally (SPEC §8)

- Status: **applied**
- SPEC §8 eligibility rule, downstream of CIP-179: at most one counted Keyholder response per attested key and one key per nullifier. A nullifier stands for one PRF key; under sybil\_model 0 the accepted issuers jointly certify at most one PRF key per person \(renewals re-certify the same P\_U\), so it stands for one person. Not a result produced or sanctioned by CIP-179.
- Accepted deployment (tally configuration): verifier `9c5d74e91f3898da67424bc58ee04b8a0fc4d09fd2e8864d68de8b3f`, circuit id `36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c`, registry policy `816ba1013f8fab47698c4698e962254ac38a332d0c29368ad58a1d07`
- Verifier script: `9c5d74e91f3898da67424bc58ee04b8a0fc4d09fd2e8864d68de8b3f`
- Circuit id: `36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c`
- Sybil model: 0
- Listed issuer: `816ba1013f8fab47698c4698e962254ac38a332d0c29368ad58a1d07.473228eca41606c609cececfbb7196cb40ff6bc9bd72d80ce4efd6fc5e6f6bb5`
- Attestations: 6 seen, 6 accepted · persons (nullifiers): 5 · eligible keys: 5 · counted responses: **5**

### Per issuer

| Issuer | Authorization | Issuer key (ipk_x) | Attestations | Persons | Eligible keys | Counted responses |
|---|---|---|---:|---:|---:|---:|
| `816ba1013f…6f6bb5` | authorized | `2c484aca65…fd9ba1` | 6 | 5 | 5 | 5 |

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
| `561875256e…1f0597`/0 | 983 | 3 | `605496d6d9…847cfd` | `3a152c8e2e…09aa55` | `816ba1013f…6f6bb5` | binding |
| `f249ff23a8…555bbf`/0 | 992 | 3 | `05ce5b4ffa…eb9b33` | `60890fa2e0…adc764` | `816ba1013f…6f6bb5` | superseded by `8579e1d004…8146c3`/0 |
| `71dc1e8bfe…4c0f4a`/0 | 1001 | 3 | `3450118eff…798e4b` | `55f557f487…f09cac` | `816ba1013f…6f6bb5` | binding |
| `f45a91463b…757f91`/0 | 1010 | 3 | `45e96fab62…83e5df` | `a773fb2caa…f459c9` | `816ba1013f…6f6bb5` | binding |
| `0076697783…7cf680`/0 | 1020 | 3 | `2b323824f3…8985a6` | `d070d583f3…21e310` | `816ba1013f…6f6bb5` | binding |
| `8579e1d004…8146c3`/0 | 1032 | 3 | `05ce5b4ffa…eb9b33` | `172b48c3d8…532afa` | `816ba1013f…6f6bb5` | binding |

## Stake-weighted DRep votes on the linked Info action (ledger)

- Action `0fdcd017c762f88eeb9c001e60f0e3361084ac514f99aabbdce6f68ace55c0d6#0`: proposed in epoch 3, expires after epoch 9; survey attached.
- Voting power: Yaci Store `/governance-state/dreps` (current epoch); node distribution DIFFERS (see ledger.json).

| Vote | DReps | Voting power (ADA) |
|---|---:|---:|
| yes | 1 | 0.000000 |
| no | 1 | 0.000000 |
| abstain | 0 | 0.000000 |

| DRep | Vote | Tx | Voting power (ADA, Yaci) | Node distribution (ADA) |
|---|---|---|---:|---:|
| `key:3c26abdea638214e60ece82d5522798fd4069adeea2c59baee64c69c` | no | `042f6972e40df354` | 0.000000 | 8995.616726 |
| `key:fc2ead2e100dfd9cc555fd77e4ee49aead84813861f745d85f7b2b71` | yes | `7079d63be141f44b` | 0.000000 | 295.617078 |

Anchors examined:

- `cc2232b450e358989a13da26229815607cc264e8ffcce7e1999f51fae67fe311#0` (protocolParametersUpdate): https://devkit.yaci.xyz/plutus-costmodel-update.json — not fetched: unsupported anchor URL scheme (only file:// and http://): https://devkit.yaci.xyz/plutus-costmodel-update.json
- `0fdcd017c762f88eeb9c001e60f0e3361084ac514f99aabbdce6f68ace55c0d6#0` (information): http://127.0.0.1:41179/info-c6f2084f1c419df3.jsonld — links this survey (document from the local anchor store, matched by hash)

## Excluded responses

superseded: 1

| Tx / # | Slot | Epoch | Role | Credential | Reason |
|---|---:|---:|---|---|---|
| `561875256e…1f0597`/0 | 983 | 3 | Keyholder | `key:3a152c8e…aa55` | superseded by 423ce6ad8f5dc0cd30ddb946a2fe157891d0d60f7ef68d3774679f434337fb81/0 |

## Audit (every response naming the survey, chain order)

| Tx / # | Slot | Epoch | Role | Credential | Status | Proof | Personhood |
|---|---:|---:|---|---|---|---|---|
| `042f6972e4…207065`/0 | 972 | 3 | DRep | `key:3c26abde…c69c` | counted | B \(vote on 0fdcd017c762f88eeb9c001e60f0e3361084ac514f99aabbdce6f68ace55c0d6\#0\) | – |
| `7079d63be1…ef8d2f`/0 | 974 | 3 | DRep | `key:fc2ead2e…2b71` | counted | B \(vote on 0fdcd017c762f88eeb9c001e60f0e3361084ac514f99aabbdce6f68ace55c0d6\#0\) | – |
| `561875256e…1f0597`/0 | 983 | 3 | Keyholder | `key:3a152c8e…aa55` | excluded: superseded by 423ce6ad8f5dc0cd30ddb946a2fe157891d0d60f7ef68d3774679f434337fb81/0 | A \(required\_signers\) | – |
| `f249ff23a8…555bbf`/0 | 992 | 3 | Keyholder | `key:60890fa2…c764` | counted | A \(required\_signers\) | attestation superseded |
| `71dc1e8bfe…4c0f4a`/0 | 1001 | 3 | Keyholder | `key:55f557f4…9cac` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `f45a91463b…757f91`/0 | 1010 | 3 | Keyholder | `key:a773fb2c…59c9` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `0076697783…7cf680`/0 | 1020 | 3 | Keyholder | `key:d070d583…e310` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `423ce6ad8f…37fb81`/0 | 1023 | 3 | Keyholder | `key:3a152c8e…aa55` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `8579e1d004…8146c3`/0 | 1032 | 3 | Keyholder | `key:172b48c3…2afa` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `7f9102544e…fddce5`/0 | 1036 | 3 | Keyholder | `key:176e43f4…6b2e` | counted | A \(required\_signers\) | not attested |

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
