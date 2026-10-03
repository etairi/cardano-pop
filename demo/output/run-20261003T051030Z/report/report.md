# CIP-179 survey report: Should Cardano fund a personhood pilot?

- Survey: `0f1749fac32ed95711342c82af055a7122d083f283bcb0e94b4f6c42a7a0f582#0`
- Status: **Provisional**
- Network: Yaci DevKit devnet, network magic 42, system start 2026-10-03T04​:55​:34Z, tip block 1210 \(slot 1212\)
- Generated: 2026-10-03T05​:15​:47Z
- Current epoch: 4
- End epoch: 9 (inclusive)
- Role re-verification epoch: 4
- Eligible roles: DRep (0), Keyholder (4)
- Submission mode: public
- Owner: `key:f2eb2aeee8d0c6062111e2cba013b0e40b77d342b75578cfd5d52b59`

> A personhood-weighted signal that runs alongside the stake-weighted DRep vote on the linked Info action. Persons answer as Keyholders with a zero-knowledge personhood attestation \(one counted response per person\); DReps answer as DReps.
- Definition tx: `0f1749fac32ed95711342c82af055a7122d083f283bcb0e94b4f6c42a7a0f582` (slot 968, epoch 3, index 0)

## Notes

- Provisional: the current epoch 4 is not past end\_epoch 9; responses may still arrive and roles were re-verified at epoch 4.

## Questions

| # | Type | Prompt | Required | Constraints |
|---:|---|---|---|---|
| 0 | single-choice | Should Cardano fund a personhood pilot? | yes | choose 1 of 3 |

## Governance linkage

| Action | Expiry epoch | Attached | Reason |
|---|---:|---|---|
| `565da1f15da90532f61513dcc1b1222317e832ed4e24d87f8cc5937a310e737f#0` | 9 | yes |  |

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
- Listed issuer: `816ba1013f8fab47698c4698e962254ac38a332d0c29368ad58a1d07.b6983e9699b917a301e640c0fb51bd4a4342a71abae09b826410fc8af2cb02f8`
- Attestations: 9 seen, 7 accepted · persons (nullifiers): 5 · eligible keys: 5 · counted responses: **5**

### Per issuer

| Issuer | Authorization | Issuer key (ipk_x) | Attestations | Persons | Eligible keys | Counted responses |
|---|---|---|---:|---:|---:|---:|
| `816ba1013f…cb02f8` | authorized | `72348f401c…29dd2d` | 7 | 5 | 5 | 5 |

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
| `540fd5aaae…4a0375`/0 | 986 | 3 | `4c545bc688…402a9f` | `ed96422620…264aa7` | `816ba1013f…cb02f8` | binding |
| `f85fe2f6ad…41fa99`/0 | 998 | 3 | `55b2ea5e40…6ab85c` | `c367b4f55d…74a083` | `816ba1013f…cb02f8` | superseded by `fc532598a0…542e58`/0 |
| `2ea598d27f…45f3f9`/0 | 1008 | 3 | `6a0437e8a7…9ce18e` | `f03a220f0d…26434b` | `816ba1013f…cb02f8` | binding |
| `de7c07d83a…4e6273`/0 | 1018 | 3 | `04d363076b…1ad465` | `f0a6ef64d4…525c2c` | `816ba1013f…cb02f8` | binding |
| `5a1b4d816d…cf5f37`/0 | 1029 | 3 | `6ed62bb17e…6984c1` | `9738b8f899…d37544` | `816ba1013f…cb02f8` | superseded by `4034169cc2…bf994e`/0 |
| `fc532598a0…542e58`/0 | 1041 | 3 | `55b2ea5e40…6ab85c` | `80e3ed2d05…b44b8a` | `816ba1013f…cb02f8` | binding |
| `4034169cc2…bf994e`/0 | 1058 | 3 | `6ed62bb17e…6984c1` | `8f5079225c…b882e0` | `816ba1013f…cb02f8` | binding |
| `3a9c44a1fd…adf90f`/0 | 1067 | 3 | `04d363076b…1ad465` | `17a996de7f…6c363e` | `816ba1013f…cb02f8` | ignored: transaction is_valid = false |
| `3a9c44a1fd…adf90f`/1 | 1067 | 3 | `6a0437e8a7…9ce18e` | `f03a220f0d…26434b` | `816ba1013f…cb02f8` | ignored: transaction is_valid = false |

## Stake-weighted DRep votes on the linked Info action (ledger)

- Action `565da1f15da90532f61513dcc1b1222317e832ed4e24d87f8cc5937a310e737f#0`: proposed in epoch 3, expires after epoch 9; survey attached.
- Voting power: node: cardano-cli query drep-stake-distribution, epoch 4; Yaci Store `/governance-state/dreps` agrees.

| Vote | DReps | Voting power (ADA) |
|---|---:|---:|
| yes | 1 | 295.616902 (3.2%) |
| no | 1 | 8995.616550 (96.8%) |
| abstain | 0 | 0.000000 (0.0%) |

| DRep | Vote | Tx | Voting power (ADA, node) | Yaci Store (ADA) |
|---|---|---|---:|---:|
| `key:3a65ffb7c3cc7193a57a404eea27b4661133462639e0a172c2cb4e9e` | yes | `fc076d78f62afc01` | 295.616902 | 295.616902 |
| `key:5e13d2115305c500e894d916fc194022f30bf795250ca7cc45a0130e` | no | `d9455e48e878d8a7` | 8995.616550 | 8995.616550 |

Anchors examined:

- `cc2232b450e358989a13da26229815607cc264e8ffcce7e1999f51fae67fe311#0` (protocolParametersUpdate): https://devkit.yaci.xyz/plutus-costmodel-update.json — not fetched: cannot attach to this survey (the action expires after epoch 6, the survey's end_epoch is 9)
- `565da1f15da90532f61513dcc1b1222317e832ed4e24d87f8cc5937a310e737f#0` (information): http://127.0.0.1:41179/info-bd919f42ede696cb.jsonld — links this survey (document from the local anchor store, matched by hash)

## Excluded responses

superseded: 1

| Tx / # | Slot | Epoch | Role | Credential | Reason |
|---|---:|---:|---|---|---|
| `540fd5aaae…4a0375`/0 | 986 | 3 | Keyholder | `key:ed964226…4aa7` | superseded by 6819280e28ca5b0b3f23a5841360425f62d03e5e6a0043354509aca01956156c/0 |

## Audit (every response naming the survey, chain order)

| Tx / # | Slot | Epoch | Role | Credential | Status | Proof | Personhood |
|---|---:|---:|---|---|---|---|---|
| `d9455e48e8…d3bd5c`/0 | 975 | 3 | DRep | `key:5e13d211…130e` | counted | B \(vote on 565da1f15da90532f61513dcc1b1222317e832ed4e24d87f8cc5937a310e737f\#0\) | – |
| `fc076d78f6…4161fe`/0 | 977 | 3 | DRep | `key:3a65ffb7…4e9e` | counted | B \(vote on 565da1f15da90532f61513dcc1b1222317e832ed4e24d87f8cc5937a310e737f\#0\) | – |
| `540fd5aaae…4a0375`/0 | 986 | 3 | Keyholder | `key:ed964226…4aa7` | excluded: superseded by 6819280e28ca5b0b3f23a5841360425f62d03e5e6a0043354509aca01956156c/0 | A \(required\_signers\) | – |
| `f85fe2f6ad…41fa99`/0 | 998 | 3 | Keyholder | `key:c367b4f5…a083` | counted | A \(required\_signers\) | attestation superseded |
| `2ea598d27f…45f3f9`/0 | 1008 | 3 | Keyholder | `key:f03a220f…434b` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `de7c07d83a…4e6273`/0 | 1018 | 3 | Keyholder | `key:f0a6ef64…5c2c` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `5a1b4d816d…cf5f37`/0 | 1029 | 3 | Keyholder | `key:9738b8f8…7544` | counted | A \(required\_signers\) | attestation superseded |
| `6819280e28…56156c`/0 | 1032 | 3 | Keyholder | `key:ed964226…4aa7` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `fc532598a0…542e58`/0 | 1041 | 3 | Keyholder | `key:80e3ed2d…4b8a` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `0a1b880f85…5f8d3b`/0 | 1045 | 3 | Keyholder | `key:632b073b…0a0f` | counted | A \(required\_signers\) | not attested |
| `4034169cc2…bf994e`/0 | 1058 | 3 | Keyholder | `key:8f507922…82e0` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |

## Ignored transactions

- `3a9c44a1fd0a954cf0badf7e0154777756c898333fc7382f7223ccc3b9adf90f` (slot 1067): is\_valid = false: label-17 metadata and redeemers of a failed transaction are ignored \(SPEC §8.1\)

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
