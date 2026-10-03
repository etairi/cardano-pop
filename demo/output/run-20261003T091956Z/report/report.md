# CIP-179 survey report: Should Cardano fund a personhood pilot?

- Survey: `29044e06246710b84b0423c1cc3e30b56ed7bb6b585ef16aebe55d7a1d723827#0`
- Status: **Provisional**
- Network: Yaci DevKit devnet, network magic 42, system start 2026-10-03T09​:05​:00Z, tip block 1208 \(slot 1210\)
- Generated: 2026-10-03T09​:25​:10Z
- Current epoch: 4
- End epoch: 9 (inclusive)
- Role re-verification epoch: 4
- Eligible roles: DRep (0), Keyholder (4)
- Submission mode: public
- Owner: `key:89843f39df9432192ccd110e0fffe627f69ead20ded339e6f59a074f`

> A personhood-weighted signal that runs alongside the stake-weighted DRep vote on the linked Info action. Persons answer as Keyholders with a zero-knowledge personhood attestation \(one counted response per person\); DReps answer as DReps.
- Definition tx: `29044e06246710b84b0423c1cc3e30b56ed7bb6b585ef16aebe55d7a1d723827` (slot 975, epoch 3, index 0)

## Notes

- Provisional: the current epoch 4 is not past end\_epoch 9; responses may still arrive and roles were re-verified at epoch 4.

## Questions

| # | Type | Prompt | Required | Constraints |
|---:|---|---|---|---|
| 0 | single-choice | Should Cardano fund a personhood pilot? | yes | choose 1 of 3 |

## Governance linkage

| Action | Expiry epoch | Attached | Reason |
|---|---:|---|---|
| `c9953cd7b9034d026b149dd467eaa3fbd0f049756992f1e0f371666b2705dd57#0` | 9 | yes |  |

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
- Accepted deployment (tally configuration): verifier `af3a15819488c84aabb4ba4f196c816d5a4e93d5ef14da539a795edb`, circuit id `36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c`, registry policy `f5106ba82c81276365c9cb0cf3b51340257f3e8c3a83582b4346a911`
- Verifier script: `af3a15819488c84aabb4ba4f196c816d5a4e93d5ef14da539a795edb`
- Circuit id: `36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c`
- Sybil model: 0
- Listed issuer: `f5106ba82c81276365c9cb0cf3b51340257f3e8c3a83582b4346a911.86a0d5c0685ce2c40d348fb437b8a04ec3b5e3ee8693f58ca9afb3ba2e79a0f4`
- Attestations: 9 seen, 7 accepted · persons (nullifiers): 5 · eligible keys: 5 · counted responses: **5**

### Per issuer

| Issuer | Authorization | Issuer key (ipk_x) | Attestations | Persons | Eligible keys | Counted responses |
|---|---|---|---:|---:|---:|---:|
| `f5106ba82c…79a0f4` | authorized | `5ee4ff6fb2…1d4c06` | 7 | 5 | 5 | 5 |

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
| `8f521d114c…4fd901`/0 | 994 | 3 | `343e28a1aa…afe18a` | `459fc8eb37…26937b` | `f5106ba82c…79a0f4` | binding |
| `766b41c116…26b8d5`/0 | 1003 | 3 | `11ae64af45…72e2f2` | `be34003700…700603` | `f5106ba82c…79a0f4` | superseded by `36922b987b…652e8c`/0 |
| `cde011d1a8…ea5fe1`/0 | 1014 | 3 | `6634b68909…60ed4d` | `0e25923e1d…3c8613` | `f5106ba82c…79a0f4` | binding |
| `3f7df1d7ee…dc869b`/0 | 1024 | 3 | `3ee3e9566b…1f39c1` | `7d935442a1…c06600` | `f5106ba82c…79a0f4` | binding |
| `18f2bdc7c5…1afb06`/0 | 1033 | 3 | `239f5c4141…659ac8` | `8d83cb7753…ff982d` | `f5106ba82c…79a0f4` | superseded by `9aa365e085…dc6d64`/0 |
| `36922b987b…652e8c`/0 | 1045 | 3 | `11ae64af45…72e2f2` | `13b22cbf11…d04251` | `f5106ba82c…79a0f4` | binding |
| `9aa365e085…dc6d64`/0 | 1065 | 3 | `239f5c4141…659ac8` | `995f3f00b9…93cc56` | `f5106ba82c…79a0f4` | binding |
| `cf45355c18…c4da2e`/0 | 1075 | 3 | `3ee3e9566b…1f39c1` | `ac8ddab04b…77175a` | `f5106ba82c…79a0f4` | ignored: transaction is_valid = false |
| `cf45355c18…c4da2e`/1 | 1075 | 3 | `6634b68909…60ed4d` | `0e25923e1d…3c8613` | `f5106ba82c…79a0f4` | ignored: transaction is_valid = false |

## Stake-weighted DRep votes on the linked Info action (ledger)

- Action `c9953cd7b9034d026b149dd467eaa3fbd0f049756992f1e0f371666b2705dd57#0`: proposed in epoch 3, expires after epoch 9; survey attached.
- Voting power: node: cardano-cli query drep-stake-distribution, epoch 4; Yaci Store `/governance-state/dreps` agrees.

| Vote | DReps | Voting power (ADA) |
|---|---:|---:|
| yes | 1 | 295.616902 (3.2%) |
| no | 1 | 8995.616550 (96.8%) |
| abstain | 0 | 0.000000 (0.0%) |

| DRep | Vote | Tx | Voting power (ADA, node) | Yaci Store (ADA) |
|---|---|---|---:|---:|
| `key:0e6a7b52e2377e76f114b5c1f0413a5f49b22fc4ed762f4f97aadd11` | yes | `f012dfcf6917c7a7` | 295.616902 | 295.616902 |
| `key:13a182017db171517f7f8f9640b461486ccbe42d5b7def9f6f69de40` | no | `f03507fe80dcb5ec` | 8995.616550 | 8995.616550 |

Anchors examined:

- `cc2232b450e358989a13da26229815607cc264e8ffcce7e1999f51fae67fe311#0` (protocolParametersUpdate): https://devkit.yaci.xyz/plutus-costmodel-update.json — not fetched: cannot attach to this survey (the action expires after epoch 6, the survey's end_epoch is 9)
- `c9953cd7b9034d026b149dd467eaa3fbd0f049756992f1e0f371666b2705dd57#0` (information): http://127.0.0.1:41179/info-7ddbd42d84d3265f.jsonld — links this survey (document from the local anchor store, matched by hash)

## Excluded responses

superseded: 1

| Tx / # | Slot | Epoch | Role | Credential | Reason |
|---|---:|---:|---|---|---|
| `8f521d114c…4fd901`/0 | 994 | 3 | Keyholder | `key:459fc8eb…937b` | superseded by 7836be21895023c6e8ab2deb091ceb509572dd6ec43360200d92e78c4179e130/0 |

## Audit (every response naming the survey, chain order)

| Tx / # | Slot | Epoch | Role | Credential | Status | Proof | Personhood |
|---|---:|---:|---|---|---|---|---|
| `f03507fe80…8055b9`/0 | 983 | 3 | DRep | `key:13a18201…de40` | counted | B \(vote on c9953cd7b9034d026b149dd467eaa3fbd0f049756992f1e0f371666b2705dd57\#0\) | – |
| `f012dfcf69…f0fda1`/0 | 985 | 3 | DRep | `key:0e6a7b52…dd11` | counted | B \(vote on c9953cd7b9034d026b149dd467eaa3fbd0f049756992f1e0f371666b2705dd57\#0\) | – |
| `8f521d114c…4fd901`/0 | 994 | 3 | Keyholder | `key:459fc8eb…937b` | excluded: superseded by 7836be21895023c6e8ab2deb091ceb509572dd6ec43360200d92e78c4179e130/0 | A \(required\_signers\) | – |
| `766b41c116…26b8d5`/0 | 1003 | 3 | Keyholder | `key:be340037…0603` | counted | A \(required\_signers\) | attestation superseded |
| `cde011d1a8…ea5fe1`/0 | 1014 | 3 | Keyholder | `key:0e25923e…8613` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `3f7df1d7ee…dc869b`/0 | 1024 | 3 | Keyholder | `key:7d935442…6600` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `18f2bdc7c5…1afb06`/0 | 1033 | 3 | Keyholder | `key:8d83cb77…982d` | counted | A \(required\_signers\) | attestation superseded |
| `7836be2189…79e130`/0 | 1036 | 3 | Keyholder | `key:459fc8eb…937b` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `36922b987b…652e8c`/0 | 1045 | 3 | Keyholder | `key:13b22cbf…4251` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `07ebf13dcc…6ef9d7`/0 | 1050 | 3 | Keyholder | `key:8874836e…7289` | counted | A \(required\_signers\) | not attested |
| `9aa365e085…dc6d64`/0 | 1065 | 3 | Keyholder | `key:995f3f00…cc56` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |

## Ignored transactions

- `cf45355c1851025049152513ac09617c9f6b960c6ae73bced1e5ca15f4c4da2e` (slot 1075): is\_valid = false: label-17 metadata and redeemers of a failed transaction are ignored \(SPEC §8.1\)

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
16. issuer entries \(SPEC §8.5\): for each listed registry entry the report shows whether its datum's info carries a valid authorization signature by its issuer key, as checked by the data source \(authorized, unauthorized or unknown\). An unauthorized or unknown entry still counts, because the registry enforces prf\_base = H\(ipk\) at registration, but carries a warning: survey creators SHOULD list only authorized entries
17. registry entries and SPEC §6.1 \(SPEC §8.5\): if any listed registry entry is known to violate the Register rules of SPEC §6.1 \(datum integers in \[0, q\) and a 28-byte admin, ipk on Jubjub and not of small order, prf\_base = H\(ipk\)\), as checked by the data source, or because its ipk\_x is 0 \(the identity or the point of order 2 if on the curve; under the identity anyone can forge issuer signatures\), the registry holding it is not the reference one: personhood is not applicable \(unaccepted deployment: registry entry violates SPEC §6.1\) and nothing is counted. Small order is not prime order: keys outside the prime-order subgroup that are not of small order, such as the twin \(x, -y\) of an honest key, satisfy SPEC §6.1 and count. An entry the data source did not check counts as for any listed entry
