# CIP-179 survey report: Should Cardano fund a personhood pilot?

- Survey: `42f0efb0aa8de4d0bc806d0ce04a4c076430aca83bffe13367f266af5d57a268#0`
- Status: **Provisional**
- Network: Yaci DevKit devnet, network magic 42, system start 2026-10-03T10​:04​:23Z, tip block 1204 \(slot 1207\)
- Generated: 2026-10-03T10​:24​:32Z
- Current epoch: 4
- End epoch: 9 (inclusive)
- Role re-verification epoch: 4
- Eligible roles: DRep (0), Keyholder (4)
- Submission mode: public
- Owner: `key:3a6d1338838c3d4ff4c50b9f8284d930c4f797d2c8760dda064effa0`

> A personhood-weighted signal that runs alongside the stake-weighted DRep vote on the linked Info action. Persons answer as Keyholders with a zero-knowledge personhood attestation \(one counted response per person\); DReps answer as DReps.
- Definition tx: `42f0efb0aa8de4d0bc806d0ce04a4c076430aca83bffe13367f266af5d57a268` (slot 1034, epoch 3, index 0)

## Notes

- Provisional: the current epoch 4 is not past end\_epoch 9; responses may still arrive and roles were re-verified at epoch 4.

## Questions

| # | Type | Prompt | Required | Constraints |
|---:|---|---|---|---|
| 0 | single-choice | Should Cardano fund a personhood pilot? | yes | choose 1 of 3 |

## Governance linkage

| Action | Expiry epoch | Attached | Reason |
|---|---:|---|---|
| `a7b61c5ac9c6d93d16988c7ff6c5871821306b58814e585c85f61b2e94018cd1#0` | 9 | yes |  |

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
- Listed issuer: `f5106ba82c81276365c9cb0cf3b51340257f3e8c3a83582b4346a911.9712b7106c34e117499bf7c289bbe6fb34fd6e740423fb57b228bda68a60b300`
- Attestations: 9 seen, 7 accepted · persons (nullifiers): 5 · eligible keys: 5 · counted responses: **5**

### Per issuer

| Issuer | Authorization | Issuer key (ipk_x) | Attestations | Persons | Eligible keys | Counted responses |
|---|---|---|---:|---:|---:|---:|
| `f5106ba82c…60b300` | authorized | `3f823bea4b…e1be18` | 7 | 5 | 5 | 5 |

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
| `8aaf262401…4e4e97`/0 | 1062 | 3 | `1b4364a013…ab161c` | `c12adbbb6e…0f2b8f` | `f5106ba82c…60b300` | binding |
| `998211d621…7afe08`/0 | 1075 | 3 | `249b9031f8…214be9` | `93943b964a…900008` | `f5106ba82c…60b300` | superseded by `6e61c0b40c…42d564`/0 |
| `bde6921074…3db1d6`/0 | 1091 | 3 | `3e660fac63…5eb8cd` | `51d603c8b0…da74e9` | `f5106ba82c…60b300` | binding |
| `eda99974ec…4c15cf`/0 | 1105 | 3 | `385d5c5a67…f3f74f` | `a61cc883a3…688642` | `f5106ba82c…60b300` | binding |
| `e7dfb722d7…7cf49c`/0 | 1119 | 3 | `32e1555075…2ed866` | `026f908ee4…9dbe46` | `f5106ba82c…60b300` | superseded by `b605af4a70…f5d8b1`/0 |
| `6e61c0b40c…42d564`/0 | 1141 | 3 | `249b9031f8…214be9` | `3a1f843f97…175950` | `f5106ba82c…60b300` | binding |
| `b605af4a70…f5d8b1`/0 | 1172 | 3 | `32e1555075…2ed866` | `665fd37f4c…40112f` | `f5106ba82c…60b300` | binding |
| `a22c49f807…136fee`/0 | 1191 | 3 | `385d5c5a67…f3f74f` | `0f04f501c9…8d5fe7` | `f5106ba82c…60b300` | ignored: transaction is_valid = false |
| `a22c49f807…136fee`/1 | 1191 | 3 | `3e660fac63…5eb8cd` | `51d603c8b0…da74e9` | `f5106ba82c…60b300` | ignored: transaction is_valid = false |

## Stake-weighted DRep votes on the linked Info action (ledger)

- Action `a7b61c5ac9c6d93d16988c7ff6c5871821306b58814e585c85f61b2e94018cd1#0`: proposed in epoch 3, expires after epoch 9; survey attached.
- Voting power: node: cardano-cli query drep-stake-distribution, epoch 4; Yaci Store `/governance-state/dreps` agrees.

| Vote | DReps | Voting power (ADA) |
|---|---:|---:|
| yes | 1 | 295.616902 (3.2%) |
| no | 1 | 8995.616550 (96.8%) |
| abstain | 0 | 0.000000 (0.0%) |

| DRep | Vote | Tx | Voting power (ADA, node) | Yaci Store (ADA) |
|---|---|---|---:|---:|
| `key:74ce6ae5f5a2996161a03f71d16296d89abb75a264866cbfdd776f44` | no | `5046ef90e100827f` | 8995.616550 | 8995.616550 |
| `key:9be1666cb80c01ec716727da97d78e8aa47cf8bd672d4099b84a039f` | yes | `3faca30b3eb3a116` | 295.616902 | 295.616902 |

Anchors examined:

- `cc2232b450e358989a13da26229815607cc264e8ffcce7e1999f51fae67fe311#0` (protocolParametersUpdate): https://devkit.yaci.xyz/plutus-costmodel-update.json — not fetched: cannot attach to this survey (the action expires after epoch 6, the survey's end_epoch is 9)
- `a7b61c5ac9c6d93d16988c7ff6c5871821306b58814e585c85f61b2e94018cd1#0` (information): http://127.0.0.1:41179/info-8103fc864a8efb3e.jsonld — links this survey (document from the local anchor store, matched by hash)

## Excluded responses

superseded: 1

| Tx / # | Slot | Epoch | Role | Credential | Reason |
|---|---:|---:|---|---|---|
| `8aaf262401…4e4e97`/0 | 1062 | 3 | Keyholder | `key:c12adbbb…2b8f` | superseded by f753bc6eeee210a7d8a432a219b6ce921c180d39d9acb6e2651a2e9f12c59c99/0 |

## Audit (every response naming the survey, chain order)

| Tx / # | Slot | Epoch | Role | Credential | Status | Proof | Personhood |
|---|---:|---:|---|---|---|---|---|
| `5046ef90e1…cffd9e`/0 | 1045 | 3 | DRep | `key:74ce6ae5…6f44` | counted | B \(vote on a7b61c5ac9c6d93d16988c7ff6c5871821306b58814e585c85f61b2e94018cd1\#0\) | – |
| `3faca30b3e…566b1e`/0 | 1048 | 3 | DRep | `key:9be1666c…039f` | counted | B \(vote on a7b61c5ac9c6d93d16988c7ff6c5871821306b58814e585c85f61b2e94018cd1\#0\) | – |
| `8aaf262401…4e4e97`/0 | 1062 | 3 | Keyholder | `key:c12adbbb…2b8f` | excluded: superseded by f753bc6eeee210a7d8a432a219b6ce921c180d39d9acb6e2651a2e9f12c59c99/0 | A \(required\_signers\) | – |
| `998211d621…7afe08`/0 | 1075 | 3 | Keyholder | `key:93943b96…0008` | counted | A \(required\_signers\) | attestation superseded |
| `bde6921074…3db1d6`/0 | 1091 | 3 | Keyholder | `key:51d603c8…74e9` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `eda99974ec…4c15cf`/0 | 1105 | 3 | Keyholder | `key:a61cc883…8642` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `e7dfb722d7…7cf49c`/0 | 1119 | 3 | Keyholder | `key:026f908e…be46` | counted | A \(required\_signers\) | attestation superseded |
| `f753bc6eee…c59c99`/0 | 1123 | 3 | Keyholder | `key:c12adbbb…2b8f` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `6e61c0b40c…42d564`/0 | 1141 | 3 | Keyholder | `key:3a1f843f…5950` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `80d769bf11…323c15`/0 | 1147 | 3 | Keyholder | `key:03be6f4a…1b36` | counted | A \(required\_signers\) | not attested |
| `b605af4a70…f5d8b1`/0 | 1172 | 3 | Keyholder | `key:665fd37f…112f` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |

## Ignored transactions

- `a22c49f80703cd58c3034028583ea5d770b43c1f1945d450a3466d0590136fee` (slot 1191): is\_valid = false: label-17 metadata and redeemers of a failed transaction are ignored \(SPEC §8.1\)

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
