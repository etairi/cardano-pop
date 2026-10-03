# CIP-179 survey report: Should Cardano fund a personhood pilot?

- Survey: `6a995a43c1fb0af2969261008bbbe8fb920ca77a08dbee6de3db9902d2ee677d#0`
- Status: **Provisional**
- Network: Yaci DevKit devnet, network magic 42, system start 2026-10-03T08​:59​:28Z, tip block 1211 \(slot 1213\)
- Generated: 2026-10-03T09​:19​:42Z
- Current epoch: 4
- End epoch: 9 (inclusive)
- Role re-verification epoch: 4
- Eligible roles: DRep (0), Keyholder (4)
- Submission mode: public
- Owner: `key:fd5a607018e62aa4376d7a3da56ad593c20415bdf0597b8e591acfcc`

> A personhood-weighted signal that runs alongside the stake-weighted DRep vote on the linked Info action. Persons answer as Keyholders with a zero-knowledge personhood attestation \(one counted response per person\); DReps answer as DReps.
- Definition tx: `6a995a43c1fb0af2969261008bbbe8fb920ca77a08dbee6de3db9902d2ee677d` (slot 975, epoch 3, index 0)

## Notes

- Provisional: the current epoch 4 is not past end\_epoch 9; responses may still arrive and roles were re-verified at epoch 4.

## Questions

| # | Type | Prompt | Required | Constraints |
|---:|---|---|---|---|
| 0 | single-choice | Should Cardano fund a personhood pilot? | yes | choose 1 of 3 |

## Governance linkage

| Action | Expiry epoch | Attached | Reason |
|---|---:|---|---|
| `2780d99d7dd8fed9531f6de014fb94387d28cc6c360cf2cebd1f48b34efa6cb7#0` | 9 | yes |  |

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
- Listed issuer: `f5106ba82c81276365c9cb0cf3b51340257f3e8c3a83582b4346a911.96873ecd3612defcc06c7e4daacf83e9bfc9d9a8b16dee948c3c85ced0c8e67f`
- Attestations: 9 seen, 7 accepted · persons (nullifiers): 5 · eligible keys: 5 · counted responses: **5**

### Per issuer

| Issuer | Authorization | Issuer key (ipk_x) | Attestations | Persons | Eligible keys | Counted responses |
|---|---|---|---:|---:|---:|---:|
| `f5106ba82c…c8e67f` | authorized | `6c5d238497…df3571` | 7 | 5 | 5 | 5 |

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
| `fac21d0fd8…58f194`/0 | 995 | 3 | `2f283055ee…adfbe2` | `c4be83de0e…d43ea1` | `f5106ba82c…c8e67f` | binding |
| `e3746c6611…88c613`/0 | 1005 | 3 | `5f9c07e9ca…b8961f` | `26b398b9c4…318790` | `f5106ba82c…c8e67f` | superseded by `70c8ff690c…b39d21`/0 |
| `1052313ce6…7a5d5d`/0 | 1017 | 3 | `478e3cfc79…496bea` | `255dc8312c…c9ed59` | `f5106ba82c…c8e67f` | binding |
| `542a570bf6…2a8c0e`/0 | 1030 | 3 | `3ab296d7d6…58ac70` | `439f1de2d3…c96793` | `f5106ba82c…c8e67f` | binding |
| `6c055ad526…13c0cd`/0 | 1043 | 3 | `12e7d2c3d2…0b8b1d` | `26aaeaeca6…ad8745` | `f5106ba82c…c8e67f` | superseded by `21e36925e1…a1e9ec`/0 |
| `70c8ff690c…b39d21`/0 | 1058 | 3 | `5f9c07e9ca…b8961f` | `7f594cbbba…15e35e` | `f5106ba82c…c8e67f` | binding |
| `21e36925e1…a1e9ec`/0 | 1077 | 3 | `12e7d2c3d2…0b8b1d` | `f05208c79f…e3841e` | `f5106ba82c…c8e67f` | binding |
| `cad0cb1dda…d2fb1b`/0 | 1088 | 3 | `3ab296d7d6…58ac70` | `5fe825698a…8a5d3d` | `f5106ba82c…c8e67f` | ignored: transaction is_valid = false |
| `cad0cb1dda…d2fb1b`/1 | 1088 | 3 | `478e3cfc79…496bea` | `255dc8312c…c9ed59` | `f5106ba82c…c8e67f` | ignored: transaction is_valid = false |

## Stake-weighted DRep votes on the linked Info action (ledger)

- Action `2780d99d7dd8fed9531f6de014fb94387d28cc6c360cf2cebd1f48b34efa6cb7#0`: proposed in epoch 3, expires after epoch 9; survey attached.
- Voting power: node: cardano-cli query drep-stake-distribution, epoch 4; Yaci Store `/governance-state/dreps` agrees.

| Vote | DReps | Voting power (ADA) |
|---|---:|---:|
| yes | 1 | 295.616902 (3.2%) |
| no | 1 | 8995.616550 (96.8%) |
| abstain | 0 | 0.000000 (0.0%) |

| DRep | Vote | Tx | Voting power (ADA, node) | Yaci Store (ADA) |
|---|---|---|---:|---:|
| `key:39930c0d37a8c4bc0fb700a1a20a1e7b4c98d74e5fb8d9bf8e8f8470` | yes | `fd6c782e33244ee5` | 295.616902 | 295.616902 |
| `key:722b7c80227254c350eaf0941e9feb3de97cb58bf7a069b43a1c6ee7` | no | `ff0143156a2003ee` | 8995.616550 | 8995.616550 |

Anchors examined:

- `cc2232b450e358989a13da26229815607cc264e8ffcce7e1999f51fae67fe311#0` (protocolParametersUpdate): https://devkit.yaci.xyz/plutus-costmodel-update.json — not fetched: cannot attach to this survey (the action expires after epoch 6, the survey's end_epoch is 9)
- `2780d99d7dd8fed9531f6de014fb94387d28cc6c360cf2cebd1f48b34efa6cb7#0` (information): http://127.0.0.1:41179/info-34686061be25097d.jsonld — links this survey (document from the local anchor store, matched by hash)

## Excluded responses

superseded: 1

| Tx / # | Slot | Epoch | Role | Credential | Reason |
|---|---:|---:|---|---|---|
| `fac21d0fd8…58f194`/0 | 995 | 3 | Keyholder | `key:c4be83de…3ea1` | superseded by 44ba7764b364ccdb6152c4eb747f5e5c4d7d6d3eceb5ea2fd76316acf137b723/0 |

## Audit (every response naming the survey, chain order)

| Tx / # | Slot | Epoch | Role | Credential | Status | Proof | Personhood |
|---|---:|---:|---|---|---|---|---|
| `ff0143156a…acf6ef`/0 | 982 | 3 | DRep | `key:722b7c80…6ee7` | counted | B \(vote on 2780d99d7dd8fed9531f6de014fb94387d28cc6c360cf2cebd1f48b34efa6cb7\#0\) | – |
| `fd6c782e33…c3a49e`/0 | 984 | 3 | DRep | `key:39930c0d…8470` | counted | B \(vote on 2780d99d7dd8fed9531f6de014fb94387d28cc6c360cf2cebd1f48b34efa6cb7\#0\) | – |
| `fac21d0fd8…58f194`/0 | 995 | 3 | Keyholder | `key:c4be83de…3ea1` | excluded: superseded by 44ba7764b364ccdb6152c4eb747f5e5c4d7d6d3eceb5ea2fd76316acf137b723/0 | A \(required\_signers\) | – |
| `e3746c6611…88c613`/0 | 1005 | 3 | Keyholder | `key:26b398b9…8790` | counted | A \(required\_signers\) | attestation superseded |
| `1052313ce6…7a5d5d`/0 | 1017 | 3 | Keyholder | `key:255dc831…ed59` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `542a570bf6…2a8c0e`/0 | 1030 | 3 | Keyholder | `key:439f1de2…6793` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `6c055ad526…13c0cd`/0 | 1043 | 3 | Keyholder | `key:26aaeaec…8745` | counted | A \(required\_signers\) | attestation superseded |
| `44ba7764b3…37b723`/0 | 1047 | 3 | Keyholder | `key:c4be83de…3ea1` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `70c8ff690c…b39d21`/0 | 1058 | 3 | Keyholder | `key:7f594cbb…e35e` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `b40e815bfc…8cd2ea`/0 | 1062 | 3 | Keyholder | `key:abf333e4…722d` | counted | A \(required\_signers\) | not attested |
| `21e36925e1…a1e9ec`/0 | 1077 | 3 | Keyholder | `key:f05208c7…841e` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |

## Ignored transactions

- `cad0cb1ddaec14ec5304ef4025be1081aed8f0bb43ed10ee15121a9180d2fb1b` (slot 1088): is\_valid = false: label-17 metadata and redeemers of a failed transaction are ignored \(SPEC §8.1\)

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
