# CIP-179 survey report: Should Cardano fund a personhood pilot?

- Survey: `476a43612486500e27159e89460741e994308a5fb50ec2b2cba46e92ac705f38#0`
- Status: **Provisional**
- Network: Yaci DevKit devnet, network magic 42, system start 2026-10-03T07​:12​:40Z, tip block 1212 \(slot 1214\)
- Generated: 2026-10-03T07​:32​:54Z
- Current epoch: 4
- End epoch: 9 (inclusive)
- Role re-verification epoch: 4
- Eligible roles: DRep (0), Keyholder (4)
- Submission mode: public
- Owner: `key:2210636d3505031a22b18c35dcea3adba713f42283dad0144d98b97a`

> A personhood-weighted signal that runs alongside the stake-weighted DRep vote on the linked Info action. Persons answer as Keyholders with a zero-knowledge personhood attestation \(one counted response per person\); DReps answer as DReps.
- Definition tx: `476a43612486500e27159e89460741e994308a5fb50ec2b2cba46e92ac705f38` (slot 965, epoch 3, index 0)

## Notes

- Provisional: the current epoch 4 is not past end\_epoch 9; responses may still arrive and roles were re-verified at epoch 4.

## Questions

| # | Type | Prompt | Required | Constraints |
|---:|---|---|---|---|
| 0 | single-choice | Should Cardano fund a personhood pilot? | yes | choose 1 of 3 |

## Governance linkage

| Action | Expiry epoch | Attached | Reason |
|---|---:|---|---|
| `087c391159ab95ea12af3c42247602b8ed369742905a1e36f1177f31651b82e6#0` | 9 | yes |  |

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
- Listed issuer: `f5106ba82c81276365c9cb0cf3b51340257f3e8c3a83582b4346a911.25af31a49000c01b7ee4cdad0dae4ab30f462ddc6fc9c42bd68129f871a3c96a`
- Attestations: 9 seen, 7 accepted · persons (nullifiers): 5 · eligible keys: 5 · counted responses: **5**

### Per issuer

| Issuer | Authorization | Issuer key (ipk_x) | Attestations | Persons | Eligible keys | Counted responses |
|---|---|---|---:|---:|---:|---:|
| `f5106ba82c…a3c96a` | authorized | `7154d3df14…b8904c` | 7 | 5 | 5 | 5 |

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
| `2ad34f4ef2…b28ae2`/0 | 982 | 3 | `2ae2ddb5fc…a94cbb` | `9d3c1904a9…7d7287` | `f5106ba82c…a3c96a` | binding |
| `56039f4f9c…139f8c`/0 | 991 | 3 | `6ec1d46147…c3248f` | `9452916ad1…1e34e9` | `f5106ba82c…a3c96a` | superseded by `42cb3f26e4…f22936`/0 |
| `73d5988295…b2c13a`/0 | 1000 | 3 | `412f56dd25…ca323f` | `bfd81936a0…0bae2a` | `f5106ba82c…a3c96a` | binding |
| `1a5fa55fbe…df0356`/0 | 1009 | 3 | `04a6ac5c6b…faa7d6` | `bfb1b2a141…14abaf` | `f5106ba82c…a3c96a` | binding |
| `0af97951ca…a4e5a5`/0 | 1018 | 3 | `475d223051…e0bab4` | `2fdb9a0152…53b77e` | `f5106ba82c…a3c96a` | superseded by `380be76942…8ff125`/0 |
| `42cb3f26e4…f22936`/0 | 1030 | 3 | `6ec1d46147…c3248f` | `3c952121f2…c7488e` | `f5106ba82c…a3c96a` | binding |
| `380be76942…8ff125`/0 | 1048 | 3 | `475d223051…e0bab4` | `7f6307e9cb…dfc651` | `f5106ba82c…a3c96a` | binding |
| `004c8400c1…66130b`/0 | 1058 | 3 | `04a6ac5c6b…faa7d6` | `75d00251e8…92c83e` | `f5106ba82c…a3c96a` | ignored: transaction is_valid = false |
| `004c8400c1…66130b`/1 | 1058 | 3 | `412f56dd25…ca323f` | `bfd81936a0…0bae2a` | `f5106ba82c…a3c96a` | ignored: transaction is_valid = false |

## Stake-weighted DRep votes on the linked Info action (ledger)

- Action `087c391159ab95ea12af3c42247602b8ed369742905a1e36f1177f31651b82e6#0`: proposed in epoch 3, expires after epoch 9; survey attached.
- Voting power: node: cardano-cli query drep-stake-distribution, epoch 4; Yaci Store `/governance-state/dreps` agrees.

| Vote | DReps | Voting power (ADA) |
|---|---:|---:|
| yes | 1 | 295.616902 (3.2%) |
| no | 1 | 8995.616550 (96.8%) |
| abstain | 0 | 0.000000 (0.0%) |

| DRep | Vote | Tx | Voting power (ADA, node) | Yaci Store (ADA) |
|---|---|---|---:|---:|
| `key:51951be818141c329ff6bc6f212189257c521612189a3b26b347e6b5` | yes | `686cd3d4420e5036` | 295.616902 | 295.616902 |
| `key:86dc563d6637a190968ad82d470ab01e5fea891d277326077f629756` | no | `607b32891a0df7e5` | 8995.616550 | 8995.616550 |

Anchors examined:

- `cc2232b450e358989a13da26229815607cc264e8ffcce7e1999f51fae67fe311#0` (protocolParametersUpdate): https://devkit.yaci.xyz/plutus-costmodel-update.json — not fetched: cannot attach to this survey (the action expires after epoch 6, the survey's end_epoch is 9)
- `087c391159ab95ea12af3c42247602b8ed369742905a1e36f1177f31651b82e6#0` (information): http://127.0.0.1:41179/info-bfee92ea8787b5d3.jsonld — links this survey (document from the local anchor store, matched by hash)

## Excluded responses

superseded: 1

| Tx / # | Slot | Epoch | Role | Credential | Reason |
|---|---:|---:|---|---|---|
| `2ad34f4ef2…b28ae2`/0 | 982 | 3 | Keyholder | `key:9d3c1904…7287` | superseded by 5aacc401a661a3dc6f9b2e1fa151d07b017fe11daf39438c6ff89fdf80ceb055/0 |

## Audit (every response naming the survey, chain order)

| Tx / # | Slot | Epoch | Role | Credential | Status | Proof | Personhood |
|---|---:|---:|---|---|---|---|---|
| `607b32891a…ebcbf6`/0 | 971 | 3 | DRep | `key:86dc563d…9756` | counted | B \(vote on 087c391159ab95ea12af3c42247602b8ed369742905a1e36f1177f31651b82e6\#0\) | – |
| `686cd3d442…688e23`/0 | 973 | 3 | DRep | `key:51951be8…e6b5` | counted | B \(vote on 087c391159ab95ea12af3c42247602b8ed369742905a1e36f1177f31651b82e6\#0\) | – |
| `2ad34f4ef2…b28ae2`/0 | 982 | 3 | Keyholder | `key:9d3c1904…7287` | excluded: superseded by 5aacc401a661a3dc6f9b2e1fa151d07b017fe11daf39438c6ff89fdf80ceb055/0 | A \(required\_signers\) | – |
| `56039f4f9c…139f8c`/0 | 991 | 3 | Keyholder | `key:9452916a…34e9` | counted | A \(required\_signers\) | attestation superseded |
| `73d5988295…b2c13a`/0 | 1000 | 3 | Keyholder | `key:bfd81936…ae2a` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `1a5fa55fbe…df0356`/0 | 1009 | 3 | Keyholder | `key:bfb1b2a1…abaf` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `0af97951ca…a4e5a5`/0 | 1018 | 3 | Keyholder | `key:2fdb9a01…b77e` | counted | A \(required\_signers\) | attestation superseded |
| `5aacc401a6…ceb055`/0 | 1021 | 3 | Keyholder | `key:9d3c1904…7287` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `42cb3f26e4…f22936`/0 | 1030 | 3 | Keyholder | `key:3c952121…488e` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |
| `cdbd9ccd2b…9f5c6b`/0 | 1034 | 3 | Keyholder | `key:3592e637…12db` | counted | A \(required\_signers\) | not attested |
| `380be76942…8ff125`/0 | 1048 | 3 | Keyholder | `key:7f6307e9…c651` | counted | A \(required\_signers\) | counted (1 nullifier(s)) |

## Ignored transactions

- `004c8400c1a05e2a500a71fdb3eacd7d43a57a8eec67e125172a44810e66130b` (slot 1058): is\_valid = false: label-17 metadata and redeemers of a failed transaction are ignored \(SPEC §8.1\)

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
