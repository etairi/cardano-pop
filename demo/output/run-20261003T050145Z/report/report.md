# CIP-179 survey report: Should Cardano fund a personhood pilot?

- Survey: `d1fa6462930e07a9e2e21b8742e2c92d71a73d4c962067ab66daab04d0b0beb7#0`
- Status: **Provisional**
- Network: Yaci DevKit devnet, network magic 42, system start 2026-10-03T04​:46​:49Z, tip block 1208 \(slot 1210\)
- Generated: 2026-10-03T05​:07​:00Z
- Current epoch: 4
- End epoch: 9 (inclusive)
- Role re-verification epoch: 4
- Eligible roles: DRep (0), Keyholder (4)
- Submission mode: public
- Owner: `key:83b982033b0cf57de445d0828aa7f80b09b8cf8c5632b06595873964`

> A personhood-weighted signal that runs alongside the stake-weighted DRep vote on the linked Info action. Persons answer as Keyholders with a zero-knowledge personhood attestation \(one counted response per person\); DReps answer as DReps.
- Definition tx: `d1fa6462930e07a9e2e21b8742e2c92d71a73d4c962067ab66daab04d0b0beb7` (slot 968, epoch 3, index 0)

## Notes

- Provisional: the current epoch 4 is not past end\_epoch 9; responses may still arrive and roles were re-verified at epoch 4.

## Questions

| # | Type | Prompt | Required | Constraints |
|---:|---|---|---|---|
| 0 | single-choice | Should Cardano fund a personhood pilot? | yes | choose 1 of 3 |

## Governance linkage

| Action | Expiry epoch | Attached | Reason |
|---|---:|---|---|
| `2281e76f30eb26e6f89d1150b1d87d5111a261ead7df6966d39de57dfe423bde#0` | 9 | yes |  |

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
- Listed issuer: `816ba1013f8fab47698c4698e962254ac38a332d0c29368ad58a1d07.e82af7c3698c4301d43e3d09df54c0c23a65ab282908441bee257284c7c06329`
- Attestations: 9 seen, 7 accepted · persons (nullifiers): 5 · eligible keys: 5 · counted responses: **5**

### Per issuer

| Issuer | Authorization | Issuer key (ipk_x) | Attestations | Persons | Eligible keys | Counted responses |
|---|---|---|---:|---:|---:|---:|
| `816ba1013f…c06329` | authorized | `098e0cfbce…7349a3` | 7 | 5 | 5 | 5 |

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
| `1e6b6c1bdc…f77682`/0 | 986 | 3 | `5f4862fd78…dce8d0` | `16fb9b2807…9e0596` | `816ba1013f…c06329` | binding |
| `101534ddda…343d8c`/0 | 996 | 3 | `691e144142…e6812e` | `8c16c5230a…8d8045` | `816ba1013f…c06329` | superseded by `df11a7312e…7ef16c`/0 |
| `f5f27d3b64…066e84`/0 | 1009 | 3 | `20658058ad…1cac45` | `e186304bcc…5bc27a` | `816ba1013f…c06329` | binding |
| `912dcfce68…d69e21`/0 | 1019 | 3 | `55725e4f31…f25bda` | `29ed6b0880…47fa37` | `816ba1013f…c06329` | binding |
| `01ec2ba1ac…9ce633`/0 | 1030 | 3 | `0894109432…926554` | `808fcc9999…c63b9c` | `816ba1013f…c06329` | superseded by `77187c7c77…d9e7be`/0 |
| `df11a7312e…7ef16c`/0 | 1045 | 3 | `691e144142…e6812e` | `4aed04a528…708c65` | `816ba1013f…c06329` | binding |
| `77187c7c77…d9e7be`/0 | 1069 | 3 | `0894109432…926554` | `5de121f654…47465d` | `816ba1013f…c06329` | binding |
| `af1a4d5b14…116a9a`/0 | 1083 | 3 | `55725e4f31…f25bda` | `84ed96df2d…7aa093` | `816ba1013f…c06329` | ignored: transaction is_valid = false |
| `af1a4d5b14…116a9a`/1 | 1083 | 3 | `20658058ad…1cac45` | `e186304bcc…5bc27a` | `816ba1013f…c06329` | ignored: transaction is_valid = false |

## Stake-weighted DRep votes on the linked Info action (ledger)

- Action `2281e76f30eb26e6f89d1150b1d87d5111a261ead7df6966d39de57dfe423bde#0`: proposed in epoch 3, expires after epoch 9; survey attached.
- Voting power: node: cardano-cli query drep-stake-distribution, epoch 4; Yaci Store `/governance-state/dreps` agrees.

| Vote | DReps | Voting power (ADA) |
|---|---:|---:|
| yes | 1 | 295.616902 (3.2%) |
| no | 1 | 8995.616550 (96.8%) |
| abstain | 0 | 0.000000 (0.0%) |

| DRep | Vote | Tx | Voting power (ADA, node) | Yaci Store (ADA) |
|---|---|---|---:|---:|
| `key:1e65b79b6925e482d9b232ab5388053f95aa261023c6cbfb042c9e42` | yes | `e16fdbf28806e0f8` | 295.616902 | 295.616902 |
| `key:db86a26b9e4d34a084d523ae908225df217959c1d9825f2b28dd968a` | no | `ee433f4a601e8c61` | 8995.616550 | 8995.616550 |

Anchors examined:

- `cc2232b450e358989a13da26229815607cc264e8ffcce7e1999f51fae67fe311#0` (protocolParametersUpdate): https://devkit.yaci.xyz/plutus-costmodel-update.json — not fetched: cannot attach to this survey (the action expires after epoch 6, the survey's end_epoch is 9)
- `2281e76f30eb26e6f89d1150b1d87d5111a261ead7df6966d39de57dfe423bde#0` (information): http://127.0.0.1:41179/info-e10f3d2408cb5ece.jsonld — links this survey (document from the local anchor store, matched by hash)

## Excluded responses

superseded: 1

| Tx / # | Slot | Epoch | Role | Credential | Reason |
|---|---:|---:|---|---|---|
| `1e6b6c1bdc…f77682`/0 | 986 | 3 | Keyholder | `key:16fb9b28…0596` | superseded by f89b062f4057f34f7c5016f6312f6e442705561b2a7e33aa1504a023d1dff475/0 |

## Audit (every response naming the survey, chain order)

| Tx / # | Slot | Epoch | Role | Credential | Status | Proof | Personhood |
|---|---:|---:|---|---|---|---|---|
| `ee433f4a60…5f95e6`/0 | 975 | 3 | DRep | `key:db86a26b…968a` | counted | B \(vote on 2281e76f30eb26e6f89d1150b1d87d5111a261ead7df6966d39de57dfe423bde\#0\) | – |
| `e16fdbf288…89986f`/0 | 977 | 3 | DRep | `key:1e65b79b…9e42` | counted | B \(vote on 2281e76f30eb26e6f89d1150b1d87d5111a261ead7df6966d39de57dfe423bde\#0\) | – |
| `1e6b6c1bdc…f77682`/0 | 986 | 3 | Keyholder | `key:16fb9b28…0596` | excluded: superseded by f89b062f4057f34f7c5016f6312f6e442705561b2a7e33aa1504a023d1dff475/0 | A \(required\_signers\) | – |
| `101534ddda…343d8c`/0 | 996 | 3 | Keyholder | `key:8c16c523…8045` | counted | A \(required\_signers\) | attestation superseded |
| `f5f27d3b64…066e84`/0 | 1009 | 3 | Keyholder | `key:e186304b…c27a` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `912dcfce68…d69e21`/0 | 1019 | 3 | Keyholder | `key:29ed6b08…fa37` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `01ec2ba1ac…9ce633`/0 | 1030 | 3 | Keyholder | `key:808fcc99…3b9c` | counted | A \(required\_signers\) | attestation superseded |
| `f89b062f40…dff475`/0 | 1033 | 3 | Keyholder | `key:16fb9b28…0596` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `df11a7312e…7ef16c`/0 | 1045 | 3 | Keyholder | `key:4aed04a5…8c65` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `e0af691847…04c9a0`/0 | 1050 | 3 | Keyholder | `key:d8ded3cb…74ad` | counted | A \(required\_signers\) | not attested |
| `77187c7c77…d9e7be`/0 | 1069 | 3 | Keyholder | `key:5de121f6…465d` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |

## Ignored transactions

- `af1a4d5b14109f9af851bbce5ecf9bbe0f7af4bef53d05080fb7316e18116a9a` (slot 1083): is\_valid = false: label-17 metadata and redeemers of a failed transaction are ignored \(SPEC §8.1\)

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
