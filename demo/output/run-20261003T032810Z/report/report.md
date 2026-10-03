# CIP-179 survey report: Should Cardano fund a personhood pilot?

- Survey: `77cd9ea287eefbebcb35bb623ad54110271fb517c8cf80c8e3b1e6f66377505f#0`
- Status: **Provisional**
- Network: Yaci DevKit devnet, network magic 42, system start 2026-10-03T03​:13​:14Z, tip block 1203 \(slot 1204\)
- Generated: 2026-10-03T03​:33​:19Z
- Current epoch: 4
- End epoch: 9 (inclusive)
- Role re-verification epoch: 4
- Eligible roles: DRep (0), Keyholder (4)
- Submission mode: public
- Owner: `key:9012b87fe2bbc98c5abe7040baff7d22cb8d5883b9e49f03f8454d67`

> A personhood-weighted signal that runs alongside the stake-weighted DRep vote on the linked Info action. Persons answer as Keyholders with a zero-knowledge personhood attestation \(one counted response per person\); DReps answer as DReps.
- Definition tx: `77cd9ea287eefbebcb35bb623ad54110271fb517c8cf80c8e3b1e6f66377505f` (slot 967, epoch 3, index 0)

## Notes

- Provisional: the current epoch 4 is not past end\_epoch 9; responses may still arrive and roles were re-verified at epoch 4.

## Questions

| # | Type | Prompt | Required | Constraints |
|---:|---|---|---|---|
| 0 | single-choice | Should Cardano fund a personhood pilot? | yes | choose 1 of 3 |

## Governance linkage

| Action | Expiry epoch | Attached | Reason |
|---|---:|---|---|
| `ae2cb5ea466a6adb376ff9e1b194f12757fddb4304e0356ade9b84f43d8fe863#0` | 9 | yes |  |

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
- Listed issuer: `816ba1013f8fab47698c4698e962254ac38a332d0c29368ad58a1d07.b2c0497addabba5d1ae67ef4e3a0d3405c51844d6e9eedc271a1a640094bd862`
- Attestations: 6 seen, 6 accepted · persons (nullifiers): 5 · eligible keys: 5 · counted responses: **5**

### Per issuer

| Issuer | Authorization | Issuer key (ipk_x) | Attestations | Persons | Eligible keys | Counted responses |
|---|---|---|---:|---:|---:|---:|
| `816ba1013f…4bd862` | authorized | `43f80e3431…0f2f5d` | 6 | 5 | 5 | 5 |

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
| `a463d9b11b…0b69cd`/0 | 985 | 3 | `3900ae219a…de901a` | `fe46c003b0…41f415` | `816ba1013f…4bd862` | binding |
| `d70543d80f…db5859`/0 | 994 | 3 | `3b7c094cd5…422d78` | `1ff8060c38…826a14` | `816ba1013f…4bd862` | superseded by `1d00e22125…3de613`/0 |
| `03031deb6a…2e25c4`/0 | 1002 | 3 | `2acef827a0…ef89d3` | `17f4713323…3d61f1` | `816ba1013f…4bd862` | binding |
| `97fe96598d…a57ed1`/0 | 1011 | 3 | `6b08505d98…6f3d4e` | `ca3e1b7ef0…ba0a46` | `816ba1013f…4bd862` | binding |
| `9b0bad4bcd…283f65`/0 | 1021 | 3 | `4382191472…990844` | `6d6ca25cba…d7d266` | `816ba1013f…4bd862` | binding |
| `1d00e22125…3de613`/0 | 1033 | 3 | `3b7c094cd5…422d78` | `cd2d5eaad2…5f1bec` | `816ba1013f…4bd862` | binding |

## Stake-weighted DRep votes on the linked Info action (ledger)

- Action `ae2cb5ea466a6adb376ff9e1b194f12757fddb4304e0356ade9b84f43d8fe863#0`: proposed in epoch 3, expires after epoch 9; survey attached.
- Voting power: Yaci Store `/governance-state/dreps` (current epoch); node distribution agrees.

| Vote | DReps | Voting power (ADA) |
|---|---:|---:|
| yes | 1 | 295.617078 (3.2%) |
| no | 1 | 8995.616726 (96.8%) |
| abstain | 0 | 0.000000 (0.0%) |

| DRep | Vote | Tx | Voting power (ADA, Yaci) | Node distribution (ADA) |
|---|---|---|---:|---:|
| `key:07f06778a2a5e1ede1ade1b87407243e9c235565b0d34bc269eebb10` | yes | `0984038aa802d0fb` | 295.617078 | 295.617078 |
| `key:127ad4de2bf1745f1a325befd457038fa05f6c9e1a0cba59f45bd4e9` | no | `6be3a7fe8b5c2071` | 8995.616726 | 8995.616726 |

Anchors examined:

- `cc2232b450e358989a13da26229815607cc264e8ffcce7e1999f51fae67fe311#0` (protocolParametersUpdate): https://devkit.yaci.xyz/plutus-costmodel-update.json — not fetched: unsupported anchor URL scheme (only file:// and http://): https://devkit.yaci.xyz/plutus-costmodel-update.json
- `ae2cb5ea466a6adb376ff9e1b194f12757fddb4304e0356ade9b84f43d8fe863#0` (information): http://127.0.0.1:41179/info-d45c5178ada9d158.jsonld — links this survey (document from the local anchor store, matched by hash)

## Excluded responses

superseded: 1

| Tx / # | Slot | Epoch | Role | Credential | Reason |
|---|---:|---:|---|---|---|
| `a463d9b11b…0b69cd`/0 | 985 | 3 | Keyholder | `key:fe46c003…f415` | superseded by bb0e4d064c20797cfa689e21d29fa1df6650af4e058650f3510a16908ca95703/0 |

## Audit (every response naming the survey, chain order)

| Tx / # | Slot | Epoch | Role | Credential | Status | Proof | Personhood |
|---|---:|---:|---|---|---|---|---|
| `6be3a7fe8b…18d3e4`/0 | 974 | 3 | DRep | `key:127ad4de…d4e9` | counted | B \(vote on ae2cb5ea466a6adb376ff9e1b194f12757fddb4304e0356ade9b84f43d8fe863\#0\) | – |
| `0984038aa8…80f21c`/0 | 976 | 3 | DRep | `key:07f06778…bb10` | counted | B \(vote on ae2cb5ea466a6adb376ff9e1b194f12757fddb4304e0356ade9b84f43d8fe863\#0\) | – |
| `a463d9b11b…0b69cd`/0 | 985 | 3 | Keyholder | `key:fe46c003…f415` | excluded: superseded by bb0e4d064c20797cfa689e21d29fa1df6650af4e058650f3510a16908ca95703/0 | A \(required\_signers\) | – |
| `d70543d80f…db5859`/0 | 994 | 3 | Keyholder | `key:1ff8060c…6a14` | counted | A \(required\_signers\) | attestation superseded |
| `03031deb6a…2e25c4`/0 | 1002 | 3 | Keyholder | `key:17f47133…61f1` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `97fe96598d…a57ed1`/0 | 1011 | 3 | Keyholder | `key:ca3e1b7e…0a46` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `9b0bad4bcd…283f65`/0 | 1021 | 3 | Keyholder | `key:6d6ca25c…d266` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `bb0e4d064c…a95703`/0 | 1024 | 3 | Keyholder | `key:fe46c003…f415` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `1d00e22125…3de613`/0 | 1033 | 3 | Keyholder | `key:cd2d5eaa…1bec` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `82cee407a5…5d79d5`/0 | 1037 | 3 | Keyholder | `key:b3eec1ae…4b24` | counted | A \(required\_signers\) | not attested |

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
