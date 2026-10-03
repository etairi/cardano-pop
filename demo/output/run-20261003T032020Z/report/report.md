# CIP-179 survey report: Should Cardano fund a personhood pilot?

- Survey: `d1f036be32f6d55f114f7a07c7890406eabcc97d7030ab94fa59b2d495a380a5#0`
- Status: **Provisional**
- Network: Yaci DevKit devnet, network magic 42, system start 2026-10-03T03​:05​:25Z, tip block 1202 \(slot 1204\)
- Generated: 2026-10-03T03​:25​:30Z
- Current epoch: 4
- End epoch: 9 (inclusive)
- Role re-verification epoch: 4
- Eligible roles: DRep (0), Keyholder (4)
- Submission mode: public
- Owner: `key:f29c37896862df250b20fcf0a6546289acf46e00f0f359757d5ff5f5`

> A personhood-weighted signal that runs alongside the stake-weighted DRep vote on the linked Info action. Persons answer as Keyholders with a zero-knowledge personhood attestation \(one counted response per person\); DReps answer as DReps.
- Definition tx: `d1f036be32f6d55f114f7a07c7890406eabcc97d7030ab94fa59b2d495a380a5` (slot 964, epoch 3, index 0)

## Notes

- Provisional: the current epoch 4 is not past end\_epoch 9; responses may still arrive and roles were re-verified at epoch 4.

## Questions

| # | Type | Prompt | Required | Constraints |
|---:|---|---|---|---|
| 0 | single-choice | Should Cardano fund a personhood pilot? | yes | choose 1 of 3 |

## Governance linkage

| Action | Expiry epoch | Attached | Reason |
|---|---:|---|---|
| `559e2b37b0c2d77f36cd5d28294d50fa1caef05fc79e70b5b2e0b1895be7f477#0` | 9 | yes |  |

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
- Listed issuer: `816ba1013f8fab47698c4698e962254ac38a332d0c29368ad58a1d07.0fee74641f8dbef6214e9a7e4b0a5d9ffb3e049676330a2e86bc023d49ee7c5c`
- Attestations: 6 seen, 6 accepted · persons (nullifiers): 5 · eligible keys: 5 · counted responses: **5**

### Per issuer

| Issuer | Authorization | Issuer key (ipk_x) | Attestations | Persons | Eligible keys | Counted responses |
|---|---|---|---:|---:|---:|---:|
| `816ba1013f…ee7c5c` | authorized | `538a57baa6…95d404` | 6 | 5 | 5 | 5 |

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
| `c3cada5195…14e3c5`/0 | 980 | 3 | `68f557cd59…da473b` | `f6aee0ed1f…571a42` | `816ba1013f…ee7c5c` | binding |
| `5ad91c9e5c…cc3f06`/0 | 988 | 3 | `45d4136dd5…0b4147` | `ca79a164a4…2ed3c0` | `816ba1013f…ee7c5c` | superseded by `301e5099a2…7cf9e7`/0 |
| `a3fc57e7af…5e2d37`/0 | 996 | 3 | `16ff989248…663c43` | `ecdf742c5c…8d9efb` | `816ba1013f…ee7c5c` | binding |
| `33052d1164…6b83c2`/0 | 1004 | 3 | `056ac5cb91…b26adc` | `e9da277712…4a4f7e` | `816ba1013f…ee7c5c` | binding |
| `b57a3c2135…b0a865`/0 | 1013 | 3 | `65e7ebc6dd…b47466` | `c9bf65954d…6459c8` | `816ba1013f…ee7c5c` | binding |
| `301e5099a2…7cf9e7`/0 | 1025 | 3 | `45d4136dd5…0b4147` | `0aecb05540…decd97` | `816ba1013f…ee7c5c` | binding |

## Stake-weighted DRep votes on the linked Info action (ledger)

- Action `559e2b37b0c2d77f36cd5d28294d50fa1caef05fc79e70b5b2e0b1895be7f477#0`: proposed in epoch 3, expires after epoch 9; survey attached.
- Voting power: Yaci Store `/governance-state/dreps` (current epoch); node distribution agrees.

| Vote | DReps | Voting power (ADA) |
|---|---:|---:|
| yes | 1 | 295.617078 (3.2%) |
| no | 1 | 8995.616726 (96.8%) |
| abstain | 0 | 0.000000 (0.0%) |

| DRep | Vote | Tx | Voting power (ADA, Yaci) | Node distribution (ADA) |
|---|---|---|---:|---:|
| `key:1bd3f6b2c6b0d0b75ff2d3a1f8ab94a4e0580205e21f3793fda59938` | yes | `e0ba9bd4d63fb2b9` | 295.617078 | 295.617078 |
| `key:aea7610681bb0133a4dfa7509d51b643572d44ca3dfeb0cb60724e74` | no | `54a74639cca802a0` | 8995.616726 | 8995.616726 |

Anchors examined:

- `cc2232b450e358989a13da26229815607cc264e8ffcce7e1999f51fae67fe311#0` (protocolParametersUpdate): https://devkit.yaci.xyz/plutus-costmodel-update.json — not fetched: unsupported anchor URL scheme (only file:// and http://): https://devkit.yaci.xyz/plutus-costmodel-update.json
- `559e2b37b0c2d77f36cd5d28294d50fa1caef05fc79e70b5b2e0b1895be7f477#0` (information): http://127.0.0.1:41179/info-e83f84d4dbbab537.jsonld — links this survey (document from the local anchor store, matched by hash)

## Excluded responses

superseded: 1

| Tx / # | Slot | Epoch | Role | Credential | Reason |
|---|---:|---:|---|---|---|
| `c3cada5195…14e3c5`/0 | 980 | 3 | Keyholder | `key:f6aee0ed…1a42` | superseded by 090383cb31dae7b0e6ba19593c95238c992921ab9bd0dc80dc4ae6d90a4ead3e/0 |

## Audit (every response naming the survey, chain order)

| Tx / # | Slot | Epoch | Role | Credential | Status | Proof | Personhood |
|---|---:|---:|---|---|---|---|---|
| `54a74639cc…a64d61`/0 | 971 | 3 | DRep | `key:aea76106…4e74` | counted | B \(vote on 559e2b37b0c2d77f36cd5d28294d50fa1caef05fc79e70b5b2e0b1895be7f477\#0\) | – |
| `e0ba9bd4d6…ede5cd`/0 | 972 | 3 | DRep | `key:1bd3f6b2…9938` | counted | B \(vote on 559e2b37b0c2d77f36cd5d28294d50fa1caef05fc79e70b5b2e0b1895be7f477\#0\) | – |
| `c3cada5195…14e3c5`/0 | 980 | 3 | Keyholder | `key:f6aee0ed…1a42` | excluded: superseded by 090383cb31dae7b0e6ba19593c95238c992921ab9bd0dc80dc4ae6d90a4ead3e/0 | A \(required\_signers\) | – |
| `5ad91c9e5c…cc3f06`/0 | 988 | 3 | Keyholder | `key:ca79a164…d3c0` | counted | A \(required\_signers\) | attestation superseded |
| `a3fc57e7af…5e2d37`/0 | 996 | 3 | Keyholder | `key:ecdf742c…9efb` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `33052d1164…6b83c2`/0 | 1004 | 3 | Keyholder | `key:e9da2777…4f7e` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `b57a3c2135…b0a865`/0 | 1013 | 3 | Keyholder | `key:c9bf6595…59c8` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `090383cb31…4ead3e`/0 | 1016 | 3 | Keyholder | `key:f6aee0ed…1a42` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `301e5099a2…7cf9e7`/0 | 1025 | 3 | Keyholder | `key:0aecb055…cd97` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `15c92def5d…f6b9ca`/0 | 1029 | 3 | Keyholder | `key:029e83e2…35bd` | counted | A \(required\_signers\) | not attested |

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
