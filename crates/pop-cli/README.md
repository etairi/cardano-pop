# `pop`: the command-line tool of the personhood-gated CIP-179 PoC

`pop` drives the whole proof-of-concept of [`docs/SPEC.md`](../../docs/SPEC.md) (v1.2) on the local
devnet ([`devnet/`](../../devnet/README.md)): Groth16 keys and the on-chain scripts, issuers and their
registry entries, holders and their personhood credentials, CIP-179 v5 surveys linked from Info
actions, DRep votes, attested Keyholder responses relayed for the voter, and the tally with the
one-person-one-vote rule next to the stake-weighted DRep result. It uses
[`pop-core`](../pop-core) for the cryptography and [`cip179`](../cip179) for the CIP-179 codec and
tally, builds every transaction with `cardano-cli conway transaction build` (which evaluates the
Plutus scripts in-process, with the ledger's evaluator and the protocol parameters, UTxO and era
history it queries from the node; the node evaluates them again on submission), and reads the
chain through Ogmios chain-sync and Yaci Store.

```sh
cargo build --release -p pop-cli          # target/release/pop
devnet/start.sh                           # a fresh devnet (see devnet/README.md)
source devnet/env.sh                      # optional unless POP_YDK_LINK is set (pop's fallbacks use /tmp/pop-ydk)
target/release/pop --help
```

Contents: [Configuration](#configuration) · [A complete run](#a-complete-run) ·
[Commands](#commands) · [File formats](#file-formats) · [What the tally reads and checks](#what-the-tally-reads-and-checks) ·
[Trust and checks along the way](#trust-and-checks-along-the-way) · [Verification](#verification) ·
[Limitations](#limitations)

## Configuration

| setting | default | |
|---|---|---|
| `--state DIR` / `POP_STATE` | `demo/state` | wallets, issuers, holders, credentials, packages, surveys, Info actions, anchors, transactions, reports. Created with a `.gitignore` (`*`): it holds secret keys |
| `--deployment FILE` / `POP_DEPLOYMENT` | `deploy/deployment.json` | written by `onchain build`, completed by `deploy` |
| `CARDANO_CLI`, `CARDANO_NODE_SOCKET_PATH`, `TESTNET_MAGIC` | the devnet's `cardano-cli` 11.0.0.0, `/tmp/pop-ydk/…/node.sock`, 42 | as exported by `devnet/env.sh` |
| `OGMIOS_URL`, `OGMIOS_WS_URL`, `YACI_STORE_URL`, `ADMIN_URL` | `http://localhost:1337`, `ws://localhost:1337`, `http://localhost:8080/api/v1`, `http://localhost:10000` | |
| `AIKEN` | `~/.aiken/bin/aiken` (v1.1.24) | `onchain build` only |
| `POP_REPO` | this repository (found at build time) | where `demo/`, `deploy/`, `onchain/`, `artifacts/keys` are |
| `POP_ANCHOR_PORT` | 41179 | the anchor server of `gov info-action` |

Results go to **stdout** as `key: value` lines (`tx_id: …`, `survey_ref: …`, `package: …`), or JSON
for `show`, `status` and `chain tip`; progress and warnings go to **stderr**. Every command that
submits a transaction prints `tx_id: <id>` and waits until the node has it in the ledger and Yaci
Store has indexed it (`confirmed <id> in block N (slot S)`). Exit status 1 on any error, with the
reason (`error: …`, including cardano-cli's own message when a build or submission fails).

## A complete run

```sh
P=target/release/pop
$P setup                                   # circuit_id: 36de50bc…211c (existing keys are kept)
$P onchain build                           # deploy/deployment.json, deploy/*.plutus
$P wallet new funder && $P wallet fund funder 10000
$P deploy --funder funder                  # reference scripts + pop_attest's reward account

$P issuer init gov-id && $P wallet fund gov-id-admin 100
$P issuer register gov-id                  # asset_name, issuer_ref, registry_utxo

$P holder init alice
$P holder request alice --issuer gov-id --full-name Alice --dob 1990-04-12 --citizenship 1 --id NID-001
$P issuer issue gov-id --request demo/state/holders/alice/requests/gov-id.json   # credential: <file>
$P holder accept alice --credential <file>

for w in owner proposer relayer drep1; do $P wallet new $w; done
$P wallet fund owner 100; $P wallet fund proposer 300; $P wallet fund relayer 200; $P wallet fund drep1 5000
$P drep register drep1

$P survey create --owner owner --spec demo/fixtures/survey.json          # survey_ref: S, end_epoch
$P gov info-action --proposer proposer --survey S                        # gov_action_id: A (same epoch)

$P vote prepare alice --survey S --issuer gov-id --answers '{"0": "Yes"}'  # package: <pkg>
$P relay build relayer --package <pkg>                                   # tx_body: <body>
$P vote cosign alice --tx <body>                                         # witness: <wit>
$P relay submit relayer --tx <body> --witness <wit>                      # tx_id

$P drep vote drep1 --action A --vote yes --survey-response '{"survey": "S", "answers": {"0": "Yes"}}'
$P vote change alice --survey S --answers '{"0": "No"}'                  # then relay build / cosign / submit again
$P tally --survey S                                                      # report: <state>/reports/<S>/report.html
```

`demo/fixtures/` has the survey specs used in the verification runs (`survey.json` with a
personhood policy, `survey-no-personhood.json` without key 9).

## Commands

### Keys and scripts

* **`setup [--check-pk]`**: keeps `artifacts/keys/attest.{pk,vk}` if present (the verifying key must
  stay stable; `--check-pk` also loads the 72 MB proving key and checks it matches), otherwise
  runs the Groth16 setup with `OsRng` (toxic waste discarded) and writes the keys, `vk.json` and
  `vk.plutus.json`. Never overwrites a key. Prints `circuit_id` (SPEC §2.3).
* **`onchain build [--onchain DIR] [--vk FILE]`**: copies `onchain/` (sources and Aiken's package
  cache, so no network is needed) to `deploy/aiken/` and compiles it there, so the on-chain project
  is never written to; records the BLAKE2b-256 of the sources it compiled. Then `aiken blueprint
  apply` of the two `pop_attest` parameters in SPEC §6.2 order, `registry_policy` = the
  `issuer_registry` hash and then the verifying key (CBOR from pop-core), and `aiken blueprint
  convert` to `deploy/pop_attest.plutus` / `deploy/issuer_registry.plutus`. Every hash and address
  is computed twice and must agree: by aiken / its own BLAKE2b-224(0x03 ‖ script) and CIP-19
  encoding, and by `cardano-cli hash script`, `address build`, `stake-address build`. Refuses
  scripts that differ from the **published blueprint** `onchain/plutus.json` (the tally accepts
  only those, [below](#what-the-tally-reads-and-checks)), and checks that pop's own parameter
  application (`src/uplc.rs`) gives aiken's applied program byte for byte. Writes
  `deploy/deployment.json` ([format](#deploymentjson)); a deployment recorded for identical
  scripts is kept.
* **`deploy --funder W [--force]`**: publishes both scripts as reference scripts at the address of
  the always-failing script `(program 1.1.0 (lam ctx (error)))` (nobody can spend them, so no
  coin selection can consume them), then registers `pop_attest`'s reward account with a Conway
  registration certificate witnessed by the script (it runs the `publish` handler, which accepts
  only `RegisterCredential`). Records the UTxO references and the chain's system start in
  `deployment.json`; later commands refuse a deployment recorded for another chain. Idempotent.

### Wallets

* **`wallet new N`**: payment and stake keys (cardano-cli; signing keys mode 0600) and a base
  address, so the funds count as stake (a DRep wallet's own stake is delegated to it).
* **`wallet fund N ADA`**: the devnet faucet (yaci-cli admin API), then waits for the balance.
* **`wallet show [N]`**: address, balance, UTxOs, stake registration, reward balance, vote delegation, DRep id.

### Issuers and holders (SPEC §3)

* **`issuer init N`**: zkbk Schnorr/Jubjub issuer key (`IssuerSecret::generate`, which avoids the
  negligible keys whose `H(ipk)` has no on-chain hint) and the admin wallet `N-admin`.
* **`issuer register N [--admin W] [--force]`**: spends a seed UTxO of the admin wallet; mints the
  entry NFT `B256(T_ASSET ‖ seed)` with `Register { seed, prf_hint }` (pop-core
  `Registration::new`; the hint lets the registry check `prf_base = H(ipk)`, SPEC v1.1, and the
  registry refuses an `ipk` of small order, SPEC v1.2, which `IssuerSecret` keys never are); locks it
  alone at the registry address with the inline `IssuerDatum` whose `info` is the issuer's
  authorization signature on `T_AUTH ‖ asset_name ‖ admin`; the admin key is a required signer.
  Reads the entry back from the chain and checks the datum, the trust check and the authorization.
* **`issuer issue N --request F [--validity-days 365]`**: SPEC §3.1 step 3 with the mock PAV oracle
  (`issuers/N/pav.json`): verifies `π_PRF` and `π_pk`, admits a new identifier, accepts the same
  `P_U` as a renewal (same revocation id, same nullifiers), refuses another `P_U` for a known
  identifier, persists the PAV state, then writes the credential. `today` = the current UTC day.
* **`holder init N`**: PRF key `K` and holder Schnorr key (`holder.secret.json`, 0600).
* **`holder request N --issuer I --full-name … --dob YYYY-MM-DD --citizenship 0..3 --id …`**: the
  issuance request (`P_U = [K]·H(ipk)`, `π_PRF`, `π_pk`); the issuer key comes from
  `issuers/I/issuer.public.json` and is checked against the issuer's registry entry when it exists.
  A second request from the same holder has the same `P_U`: a renewal.
* **`holder accept N --credential F`**: verifies the issuer signature and that the credential
  certifies this holder's Schnorr key and PRF key; stores it as `holders/N/credentials/<issuer>.json`.

### Surveys and governance

* **`survey create --owner W --spec F [--end-epoch E] [--min-epoch-slots 120] [--allow-unauthorized]`**:
  builds a CIP-179 v5 definition from the [spec](#survey-spec) (owner = `[0, owner payment key
  hash]`, a required signer of the transaction) and validates it with `cip179::validate_definition`
  before anything is paid for. With a `personhood` section it adds key 9 (SPEC §7):
  `[pop_attest hash, circuit_id, issuer_refs, 0]` from `deployment.json` and the issuers'
  registry entries, each checked on chain (it exists under the deployment's registry, passes the
  trust check, and carries a valid authorization unless `--allow-unauthorized`). `end_epoch`
  `"auto"` = current epoch + `govActionLifetime`, so that an Info action proposed in the same epoch
  links it (CIP-179: `end_epoch` = the action's expiry epoch); if fewer than `--min-epoch-slots`
  slots remain in the epoch it first waits for the next one. Reads the definition back from Yaci
  Store and compares it. Prints `survey_ref`.
* **`survey show S`**: the definition as read from the chain (JSON), key 9 with each issuer
  entry's on-chain presence and authorization and the differences from the configured deployment.
* **`gov info-action --proposer W --survey S [--title T] [--anchor-url-base URL]`**: refuses unless
  the current epoch is `end_epoch − govActionLifetime`; writes the CIP-108 JSON-LD anchor
  ([below](#info-action-anchor)) to `<state>/anchors/`, checks its BLAKE2b-256 against
  `cardano-cli hash anchor-data`, registers the proposer's stake key if needed (the deposit-return
  account must exist), and submits the Info action with `--invalid-hereafter` = the first slot of
  the next epoch, so it is proposed in this epoch or not at all. Then reads the ledger's
  `proposedIn` / `expiresAfter` (`query gov-state`) and requires `expiresAfter = end_epoch`. Prints
  `gov_action_id`.
  *Anchor serving*: `cardano-cli` 11.0 `transaction build` downloads a proposal's anchor and
  refuses the transaction unless it hashes to the anchor hash, and accepts only HTTP(S) and IPFS
  URLs (`file://` fails with "Unsupported URL scheme"; observed). `gov info-action` therefore serves
  `<state>/anchors/` on `http://127.0.0.1:41179/` while it builds; `--anchor-url-base` uses your
  own server instead, and `gov serve-anchors [--port]` serves the directory in the foreground for
  other readers.
* **`drep register W`**: DRep key, stake-key registration (if needed), DRep registration (deposit
  `dRepDeposit`) and the delegation of the wallet's vote to its own DRep, in one transaction.
* **`drep vote W --action TX#I --vote yes|no|abstain [--survey-response JSON]`**: the ledger vote,
  and optionally a CIP-179 DRep response (role 0, credential `[0, DRep key hash]`) in the same
  transaction: mechanism A through `--required-signer-hash`, and the mechanism B binding (the vote's
  voter is the response credential and votes on a linked action). `JSON` is `{"survey":
  "TX#I", "answers": …}` ([answers](#answers)), inline or `@file`. With a response the transaction
  gets the same upper bound as a relayed vote (tip + 600 slots, never after the survey's
  `end_epoch`).

### Person votes: voter and relayer (SPEC §5–7)

* **`vote prepare H --survey S --issuer I --answers JSON [--new-key]`**: checks that the survey's key 9
  names the configured deployment and lists the issuer's registry entry, and that the entry's key
  is the credential's issuer key; validates the answers against the definition; makes a fresh
  payment key `kh` for the survey (reused for later packages of the same survey; `--new-key`
  makes another); `today` = the current UTC day; proves the attestation (pop-core
  `create_attestation`, the 72 MB proving key); verifies it natively against the on-chain registry
  datum; writes the [package](#vote-package) to `packages/pkg-<random>.json` (a name that says
  nothing about the holder, the survey or the time: the package is what the relayer receives).
  Refuses while a transaction the holder co-signed for the survey is neither on chain nor expired
  (see `vote cosign`). Prints `package`, `kh`, `nullifier`, `today`.
* **`relay build R --package F [--ttl 600]`**: checks the package and, for an attestation, that
  the deployment is the trusted one, that the survey accepts it and the issuer entry, that the
  proof verifies against the on-chain datum (`verify_attestation`, before paying), and that it is
  still day `today` (UTC). Builds the transaction: the relayer's inputs, collateral and change;
  reference inputs: the issuer's registry UTxO (found by its NFT) and the `pop_attest` reference
  script; a withdrawal of the reward account's current balance (`query stake-address-info`, never
  assumed 0) with the redeemer `[Attestation]`; `kh` as required signer; the label-17 response
  (`--metadata-cbor-file`); validity `[invalid_before, invalid_hereafter)` inside the UTC day:
  `invalid_before` = the first slot at or after `today·D`, `invalid_hereafter` = the smallest of
  the last slot at or before `(today+1)·D` and the **upper bound every vote gets**: tip + `--ttl`,
  the first slot after the survey's `end_epoch` (a later response would not count), and the last
  slot before the era's forecast horizon (the ledger cannot convert the horizon slot itself to
  time; slot ↔ time from Ogmios' era summaries). A package without an attestation (a vote change)
  gets the metadata, `kh` and that upper bound: without one a relayer could hold a co-signed change
  back and submit it after a newer answer of the same voter. Inputs of this state directory's
  pending relay builds (no `signed.json` yet, upper bound not passed; `validity.json` in the build
  directory) are not selected again, so concurrent builds never spend the same UTxO; a relayer
  with several pending votes needs several UTxOs (fund it several times). Prints `tx_body`
  (unsigned), `tx_id` and `invalid_hereafter`.
* **`vote cosign H --tx F [--max-ttl 600]`**: finds which of the holder's voting keys the
  transaction requires, and checks that the auxiliary data hashes to the body's
  `auxiliary_data_hash`, that the label-17 metadata is exactly the response of that key's latest
  package, that the package's attestation is the redeemer of the withdrawal **from `pop_attest`'s
  reward account** (redeemer indices resolved in the ledger's order of reward accounts, so a
  relayer cannot attach it to another script's withdrawal, where it would not count) of the
  account's current balance, and that the transaction **expires**: its upper bound is at most
  `--max-ttl` slots after the tip and not after the survey's `end_epoch`. Then `cardano-cli
  transaction witness` with `kh`, and records the transaction in `kh.json`. Until it is on chain
  or expired, `vote prepare` and `vote change` refuse a new package for that survey, so whoever
  holds it cannot submit it after a newer answer: a relayer can delay or drop a vote by up to the
  TTL, but not replay an older one. Prints `witness`, `tx_id`, `invalid_hereafter`.
* **`relay submit R --tx F --witness W`**: adds the relayer's witness, assembles, submits, waits.
* **`vote change H --survey S --answers JSON`**: a new response by the holder's current `kh` for the
  survey, with no proof (the key is already bound to the nullifier); relay it the same way. Refuses
  while a co-signed transaction for the survey is pending (see `vote cosign`).

### Tally and inspection

* **`tally --survey S [--out DIR]`**: see [below](#what-the-tally-reads-and-checks). Writes
  `report.json` (the cip179 `SurveyReport`, report version 3 since SPEC v1.2), `report.md`,
  `report.html` (the cip179 renderings with a stake-weighted section inserted after the
  personhood section), `ledger.json` (the stake-weighted votes, the anchors examined, data
  sources, notes), `chain-txs.json` and `ledger-view.json` (the exact tally inputs). Prints a
  summary.
* **`tally --offline DIR`**: re-runs the cip179 tally on the saved inputs of a report directory
  (`chain-txs.json`, `ledger-view.json`, the configuration recorded in `report.json`) and checks
  that the new `SurveyReport` equals the saved one as a value and that its JSON is byte-identical
  to `report.json`. `ledger.json` (the stake-weighted section, which needs the node) is not
  recomputed. A directory reproduces only with a `pop` that writes the `report_version` recorded
  in its `report.json` (the tally rules and the report format change with it); for any other
  version the command stops before reading the inputs and says so (directories written before
  SPEC v1.2 have version 2).
* **`chain tip`**, **`status`**: tip, Yaci Store height, system start, UTC day; the state directory
  and the deployment at a glance (JSON).

## File formats

### State directory

```
<state>/
  wallets/<name>/          payment.{skey,vkey} stake.{skey,vkey} wallet.json [drep.{skey,vkey} drep.json]
  issuers/<name>/          issuer.secret.json issuer.public.json issuer.json pav.json registry.json
  holders/<name>/          holder.secret.json requests/<issuer>.json credentials/<issuer>.json
                           keys/<survey>/{current, kh<n>/{kh.skey, kh.vkey, kh.json}}
                           (kh.json: the key hash, its packages, the transactions co-signed with it)
  credentials/             credentials as issued (issuer side)
  packages/                vote packages (pkg-<random>.json)
  surveys/<survey>.json    surveys created here
  gov/<action>.json        Info actions proposed here (anchor URL, hash, proposedIn, expiresAfter)
  anchors/                 CIP-108 anchor documents
  tx/<UTC>-<label>/        every transaction: build arguments, CBOR inputs, body, witnesses, signed;
                           relay builds also validity.json (the interval, so pending inputs are reserved)
  reports/<survey>/        tally outputs
```

Secret files (`*.skey`, `issuer.secret.json`, `holder.secret.json`) are mode 0600.

### Survey spec

```json
{
  "title": "…", "description": "…",
  "eligible_roles": ["drep", "keyholder"],
  "end_epoch": "auto",
  "questions": [
    {"type": "single_choice", "prompt": "Do you support the proposal?", "options": ["Yes", "No", "Abstain"], "required": true},
    {"type": "multi_select", "prompt": "…", "options": ["A", "B", "C"], "min": 0, "max": 2},
    {"type": "ranking", "prompt": "…", "options": ["A", "B", "C"], "min": 1, "max": 3},
    {"type": "numeric_range", "prompt": "…", "min": 0, "max": 100, "step": 5},
    {"type": "points_allocation", "prompt": "…", "options": ["A", "B"], "budget": 100},
    {"type": "rating", "prompt": "…", "options": ["A", "B"], "scale": [1, 5], "require_all": false},
    {"type": "custom", "prompt": "…", "schema_uri": "https://…", "schema_hash": "<64 hex>"}
  ],
  "personhood": {"issuers": ["gov-id"], "sybil_model": 0}
}
```

Roles: `drep`, `spo`, `cc`, `stakeholder`, `keyholder` or 0–4. `end_epoch`: a number or `"auto"`
(default). `personhood.issuers`: issuer names of the state directory or `"<policy>.<asset name>"`;
key 9 requires the Keyholder role (SPEC §7). Unknown fields are rejected. Public submission only.

### Answers

By question index, with the type taken from the definition: `{"0": "Yes", "1": [0, "B"], "2": 40,
"3": {"A": 60, "B": 40}, "4": [[0, 5], [1, 3]]}`. Single-choice: an option index or label;
multi-select / ranking: a list (ranking most preferred first); numeric-range: an integer;
points-allocation / rating: `{"<option>": n}` or `[[option, n], …]`; custom: a metadatum in the
cardano-cli detailed schema. Or CIP-179 `answer_item` arrays: `[[1, 0, 2], [4, 1, 35]]`. Omitted
questions are abstains. Answers are validated with `cip179::validate_answers` before anything is
proved or paid for.

### Vote package

```json
{"version": 1, "kind": "pop-vote-package",
 "survey": {"tx_id": "<hex32>", "index": 0}, "voter_kh": "<hex28>", "today": 20729,
 "response_metadata_cbor": "<CBOR of {17: [1, [response]]}>",
 "attestation": {"registry_policy": "<hex28>", "issuer": "<asset name>", "nullifier": "<BE32>",
                 "redeemer_cbor": "<CBOR of [Attestation]>", "entry": { …pop-core Attestation… }},
 "created_at": "2026-10-03T01:45:40Z"}
```

Nothing in it is secret. `attestation` is absent in a vote change. The parts are checked against
each other on every load (one Keyholder response by `[0, voter_kh]` to `survey`; the redeemer is
`[entry]`; the entry's survey, voter, day, issuer and nullifier match; on-chain ranges).

### `deployment.json`

`built_at`, `aiken_version`, `sources` (on-chain directory, BLAKE2b-256 of its sources, file
count), `circuit_id`, `vk_path`, `registry_policy`, `issuer_registry` (script file, hash, address,
size), `pop_attest` (script file, applied hash, template hash, reward address, size, the two
parameter CBORs), `plutus_json` (the applied blueprint), `network_magic`, and after `deploy` a
`chain` section: `system_start`, the reference-script UTxOs and address, the stake-registration
transaction and deposit. `deploy/aiken/` (the build copy) is ignored by git (`deploy/.gitignore`).
The record is not trusted: every command that relies on it re-derives it first
([below](#what-the-tally-reads-and-checks)).

### Info-action anchor

A CIP-108 JSON-LD document whose `@context` is the CIP-108 common context
(`CIP-0108/cip-0108.common.jsonld`, cardano-foundation/CIPs commit 65e163da, plus `"@language":
"en-us"` as in that CIP's examples) extended with the CIP-179 namespace at the root and the
`cip179` term in the `body` context (CIP-179 "CIP-179 @context terms"), and whose `body` has
`title`, `abstract`, `motivation`, `rationale` and `cip179 = {specVersion: 5, kind: "survey-link",
surveyTxId, surveyIndex}`; `authors` is empty. The anchor hash is BLAKE2b-256 of the file bytes.

## What the tally reads and checks

| need (SPEC §8) | source |
|---|---|
| order `(slot, tx_index)`, validity, required signers, withdrawals and redeemers, votes, proposals and anchors, DRep certificates, registry outputs | Ogmios chain-sync from the origin (pipelined), the node's own block order; `spends`: `inputs` = valid, `collaterals` = phase-2-invalid, anything else (a missing field, another Ogmios schema) skips the transaction with a note and marks the inputs incomplete, never "valid" |
| label-17 bytes | Yaci Store `/txs/{h}/metadata/cbor`, used only if the auxiliary data they imply (the metadata map rebuilt from every label Yaci returns, as `259({0: m})`, `m` or `[m, []]`) hashes to the auxiliary-data hash Ogmios reports for the body; otherwise the label-17 value is **left out** (fail closed) and `ledger.json` `inputs` lists it, so an indexer can drop a response but never change one (`sources.metadata.aux_data_hash_verified`, `left_out`) |
| attestations | each withdraw redeemer is mapped to its reward account in the ledger's order of the withdrawals map; only redeemers of the accepted `pop_attest` are decoded (pop-core `redeemer_from_plutus`, as lenient as the ledger) into `AttestationRecord`s |
| accepted deployment | SPEC §8's trusted `(VK, pop_attest template, R)` are the repository's `artifacts/keys/attest.vk` and the published blueprint `onchain/plutus.json` (the `aiken build` of the sources in `onchain/`, which the tally trusts; they have not been audited). `deployment.json` is re-derived from them before use: `R` = the hash of the published `issuer_registry`, `circuit_id` = the key's, the parameters = `(R, VK)`, and the verifier = the published template applied to them (`src/uplc.rs`, the program of CIP "Accepted deployments" item 3), byte for byte with the script files. A record naming any other verifier, registry or key is refused |
| DRep role membership | DRep registration / retirement certificates since the origin (complete) |
| linked actions | every proposal's anchor: a local copy in `<state>/anchors` with the right hash; otherwise it is downloaded only if the action can attach (its expiry epoch is the survey's `end_epoch`) and only from an `http://` URL, at most 1 MiB, within 5 s, without redirects (a `file://` URL from chain data is never opened); checked against the anchor hash; `body.cip179` parsed by cip179; expiry = proposal epoch + `govActionLifetime`, compared with the ledger's `expiresAfter` while the action is live |
| issuer entries | the latest datum of every registry entry (from chain-sync outputs, `tally::entry_status`): `authorization_ok` (reported only), and the datum's check against the `Register` rules of SPEC v1.2 §6.1, computed with pop-core (`registry::register_datum_violation`: integers in `[0, q)` and a 28-byte `admin`, `ipk` on Jubjub and not of small order, `prf_base = H(ipk)` recomputed). A listed entry that violates them makes personhood not applicable (cip179, SPEC §8 rule 5) and is named in the notes. Keys outside the prime-order subgroup that are not of small order (the twin `(x, −y)`, mixed order) pass; the stricter off-chain trust check (`issuer_public`: prime-order subgroup) is reported in the notes only |
| stake-weighted result | the latest vote per DRep on each linked action (chain-sync), weighted with the node's DRep stake distribution of the current epoch (`cardano-cli query drep-stake-distribution --all-dreps`); a voting DRep outside it counts 0 and makes the result incomplete (`complete`). Cross-checks: Yaci Store `/governance-state/dreps` (every page) and `/governance/live/dreps/{hash}/stake` (`sources_agree`; Yaci's aggregation lags the epoch boundary), and Yaci Store's list of votes (every page) |

The personhood rule itself is cip179's (`tally_survey`, SPEC §8), configured with the accepted
deployment; the report says "personhood not applicable" for a survey whose key 9 names another
deployment or lists a registry entry that violates SPEC §6.1 ("unaccepted deployment: registry
entry violates SPEC §6.1").

## Trust and checks along the way

* The **relayer** never pays for a proof that does not verify (native Groth16 check against the
  on-chain registry datum), and `cardano-cli transaction build` evaluates `pop_attest` again before
  producing the body (the node evaluates it once more on submission).
* The **voter** co-signs only after checking that the body commits to exactly its own response
  and attestation, the attestation on `pop_attest`'s own withdrawal, and that the body expires
  within `--max-ttl` slots (`vote cosign`); `kh` is used for nothing else. A relayer can delay or
  drop a vote, but cannot submit an older co-signed answer after a newer one.
* **Anchors** are content-addressed: whichever copy is read, it must hash to the on-chain anchor
  hash; URLs from chain data are fetched only as described above.
* **Issuer entries** listed in a survey must carry a valid issuer authorization (unless
  `--allow-unauthorized`); `vote prepare` checks the entry's key against the credential.
* **Deployments** are tied to one chain (system start), and re-derived from the trusted verifying
  key and the published blueprint before the tally (and `deploy`, `survey create`, `vote prepare`,
  `relay build`, `vote cosign`) uses them.

## Verification

Unit tests (`cargo test --release -p pop-cli`, 51 tests): slot ↔ time ↔ epoch and the SPEC §6.2
day window (chain started during the day, a start not aligned with whole seconds, exact midnight
bounds, too few slots left, the horizon cap at the last convertible slot, multi-era summaries) and
the upper bound of every vote (TTL, the survey's `end_epoch`, the horizon); the anchor (CIP-179
link and `@context` read back by cip179, BLAKE2b-256 known answers including one cross-checked
with `cardano-cli hash anchor-data`, the anchor server, the hash-addressed local store, the size
cap, and `file://` / `https://` URLs refused); answers (both forms, every question type,
refusals), the survey spec (round trip through the CIP-179 codec, key 9 wire layout), packages
(round trip, redeemer = pop-core encoding, inconsistent packages refused, neutral file names), the
pending-transaction rule of `vote prepare` / `vote change`, the reservation of pending relay
inputs, the transaction reader (fields, tampered auxiliary data, Plutus data round trip, withdraw
redeemers resolved in the ledger's order), Ogmios JSON (the devnet's bootstrap certificates,
proposal and vote; the ledger order of withdrawal redeemers; validity, failing closed on a
missing or unknown `spends`; signers, metadata, outputs; indexer metadata checked against the
auxiliary-data hash in three shapes and with several labels), Yaci Store list endpoints read to
the last page (0- and 1-based paging, a server that ignores `page`), the stake-weighted totals
(from the node's distribution; a DRep outside it counts 0 and makes the result incomplete; Yaci
disagreement reported), the accepted deployment re-derived from its trust root (an
always-succeeding verifier, another key, another registry, stale parameters and a substituted key
file all refused), parameter application to a flat UPLC program byte-identical to `aiken
blueprint apply` (`testdata/uplc-apply-fixture.json`), the registry-entry status of SPEC v1.2
§8 rule 5 (the honest entry, the twin `(x, −y)` and keys with an order-4 or order-8 torsion part
pass SPEC §6.1, the 8 keys of small order, an off-curve key, a wrong `prf_base` and an out-of-range
datum do not; cip179 then tallies a survey listing the twin's entry and refuses one listing a
small-order entry), `tally --offline` (a saved run of the current report version reproduces; one
with `report_version` 2, a string version or none is refused before its inputs are read), UTxO
parsing and selection, error truncation at a character boundary, and the collector on three
transactions captured from the
devnet with Ogmios v7.0.0: a real attested vote (`testdata/ogmios-vote-block.json`: the
attestation record the tally counts, and Yaci Store's metadata bytes hashing to the
auxiliary-data hash Ogmios reported), a transaction with two script withdrawals whose
attestation-shaped redeemer on the always-succeeding one is not collected
(`testdata/ogmios-two-withdrawals-block.json`), and a phase-2-invalid transaction carrying
attestations (`testdata/ogmios-invalid-tx-block.json`).

**After the review fixes** the end-to-end demo ([`demo/README.md`](../../demo/README.md)) is the
devnet check of this code: a fresh devnet, every command of the honest flow, the expected refusals
(each matched against its own error message), the two regression transactions (a phase-2-invalid
transaction carrying attestations, and a transaction whose attestation-shaped redeemer sits on a
second, always-succeeding script withdrawal ordered against `pop_attest` so that only the
ledger's order attributes it correctly), two forgeries refused at build, and a self-check of the
tally (personhood Yes 3 / No 2 over 5 persons; stake-weighted totals from the node's distribution,
complete, positive, agreeing with Yaci Store; every label-17 value verified). Since
`run-20261003T091424Z` it also builds, with `cardano-cli` and not `pop` (whose pop-core refuses such
keys), `issuer_registry` Register transactions for the issuer keys `(0, 1)` and `(0, q − 1)`; both
are refused at build by the registry's minting purpose, while the same construction with a key
of prime order passes. The self-check also asserts `report_version` 3, the registry-entry rule
of SPEC §8 rule 5 and `datum_check` `passes` for the listed entry.

Under SPEC v1.2, runs `demo/output/run-20261003T072736Z` (323 s) and `run-20261003T073841Z` (321 s)
passed, each with 116 steps, 4 of them expected refusals, and 0 unexpected results. Both used the
release binary built from the current sources (SHA-256 `5adfd7bf…b895`) and the v1.2 deployment
(`issuer_registry` `f5106ba8…a911`, `pop_attest` `af3a1581…5edb`, circuit id `36de50bc…211c`).
Their reports have `report_version` 3, and the listed issuer entry has `datum_check` `passes`.
With the small-order step, `run-20261003T091424Z` (324 s) and `run-20261003T091956Z` (319 s)
passed with 124 steps, 6 of them expected refusals, and 0 unexpected results, using the same
binary (its SHA-256 was the same before and after them) and deployment; `tally --offline`
reproduced both archived reports byte for byte. `run-20261003T101918Z` (323 s), the first with
the replay step `small_order.replay`, passed with 125 steps, 6 of them expected refusals, and 0
unexpected results; its build step recompiled the binary after a comment changed in a pop-core
test module, and the SHA-256 stayed `5adfd7bf…b895`.
`tally --offline` reproduced each one byte for byte, and `cargo test --release -p pop-cli` passed
51 of 51 tests on the same sources. After these runs the final review changed only two doc
comments (`src/deployment.rs`, `src/ctx.rs`: the on-chain sources are not audited); the rebuilt
binary has the same SHA-256 and the 51 tests pass again (2026-10-03, 08:40Z). Under SPEC v1.1 the
same demo passed three times after the review fixes (`run-20261003T045204Z`, `050145Z` and
`051030Z`: 325, 322 and 322 s; registry `816ba101…`, `report_version` 2). This `pop` refuses to
re-run those reports offline. The runs below predate the fixes.

**Devnet run** (`demo/output/pop-cli-verify-20261003T020242Z/`: `transcript.log`
and `transcript-part2.log` with every command, its output, exit status, duration and the load
average; `steps.tsv`; `costs.tsv`; the final reports; `pop-cli-source.tar.gz`, the pop-cli sources and
`Cargo.lock` of that binary, without pop-core and cip179, so it cannot rebuild the binary on its own).
A fresh devnet (`devnet/start.sh`, ready in
33 s), a fresh state directory, and the release binary whose SHA-256 heads the transcript; macOS
arm64, 10 cores shared with other jobs (1-minute load average 4–13). Every command of this README
ran at least once and every transaction type was submitted at least once; the expected refusals
were run as well. Part 1 (93 steps, 93 as expected):

| what | result |
|---|---|
| `setup`, `setup --check-pk`, `onchain build`, `deploy` (twice: the second is a no-op) | circuit_id `36de50bc…211c`; the build's hashes and addresses agree with cardano-cli; reference scripts published; the reward account registered through `publish` (3,905,896 CPU / 14,151 memory) |
| `issuer register` (again: refused) | `Register` with the `H(ipk)` hint (counter 2): 137,218,770 CPU / 356,871 memory, fee 315,706 lovelace (the SPEC v1.1 registry; v1.2's small-order check adds 3,083,647 CPU to a Register, `onchain/COSTS.md` §1.3) |
| issuance | 5 credentials; a second `P_U` for a known identifier refused by the PAV oracle; the same `P_U` accepted as a renewal (same revocation id) |
| `survey create`, `survey show`, `gov info-action` | `end_epoch` 10 = `proposedIn` 4 + 6 = the ledger's `expiresAfter`; a survey whose `end_epoch` does not match the current epoch refused |
| attested votes: alice, bob, carol, then alice again with `--new-key` | each `pop_attest` run 3,067,439,982 CPU / 433,889 memory (`H(ctx)` counter 2; onchain/COSTS.md §1.1 evaluates 3,067,433,913 / 433,889 for its own transaction context); fee 547,629–548,069 lovelace for 1,435–1,445 bytes; `vote prepare` 6.8–7.1 s (proving-key load 4.2–4.6 s, proof 2.1–2.2 s); `relay build` 0.7–1.1 s |
| refusals | a holder not yet adult, a survey without key 9, a co-signer whose key the transaction does not require, a co-signer whose latest package differs (a stale relayed body) |
| `drep vote` ×2 with CIP-179 responses; `vote change` | both DRep responses counted, proven by the vote binding (mechanism B; the DRep key is also a required signer, mechanism A); the change: fee 185,609 lovelace |
| `tally`, `tally --offline` | CIP-179: 4 Keyholder and 2 DRep responses counted; personhood: 4 attestations, 3 persons (alice's two keys share a nullifier: her first key's response is no longer eligible), Yes 2 / No 1; stake-weighted: yes 4,995.805767 ADA, no 1,995.805943 ADA, Yaci Store = node distribution; the offline re-run reproduces `report.json` |

Part 2 (10 steps, 10 as expected; 103 steps in all, 7 of them expected refusals, 0 unexpected
results), on the same chain:

| what | result |
|---|---|
| a non-zero reward balance | an Info action built with cardano-cli whose deposit-return account is `pop_attest`'s reward account (anyone can do this, SPEC §6.2), proposed in epoch 3 (`expiresAfter` 9): the 100 ADA deposit stayed pending through epoch 10 and reached the reward account at the start of epoch 11, i.e. `expiresAfter` + 2 |
| `vote prepare` / `relay build` / `vote cosign` / `relay submit` (dave, on a second survey with `end_epoch` 40) | `relay build` withdrew the whole balance (`withdrawal 100000000 lovelace`, which goes to the relayer's change); `pop_attest` accepted it (3,048,491,658 CPU / 394,850 memory, `H(ctx)` counter 0); balance 0 afterwards |
| `tally` of both surveys, `tally --offline` | the second survey: 1 person; the first: status Final at epoch 11 with the counts of part 1 (stake-weighted: yes 4,995.616726 ADA, no 1,995.617078 ADA: the DReps' stake less the fees of their votes); reproduced offline |
| `devnet/stop.sh` | the devnet is stopped |

Fees, sizes and execution units of every transaction are in `costs.tsv` (read offline from the
signed transactions with `cardano-cli debug transaction view`); per attested vote 541,063–548,069
lovelace for 1,368–1,445 bytes. The transcripts, the verification scripts (kept with the run, not
part of the demo) and a snapshot of the `pop-cli` sources the binary was built from are in the run
directory; after the run only comments and documentation changed (the rebuilt binary has the
same SHA-256).

## Limitations

* Devnet-oriented: plain HTTP to localhost services only (no TLS), `addr_test` addresses, the
  faucet of the Yaci DevKit admin API.
* Coin selection is simple (largest pure-ADA UTxOs first, skipping inputs of pending relay builds);
  collateral may be the same UTxO as an input.
* The stake-weighted section uses the node's current DRep stake distribution (latest epoch
  snapshot), not the distributions at each epoch boundary until the action expires; the ledger
  never ratifies an Info action anyway. A DRep registered or delegated to since the last epoch
  boundary is not in it yet and counts 0 (reported as incomplete).
* Role membership is established for DReps only; SPO, CC and Stakeholder responses are reported as
  unverifiable ("unknown") by the cip179 tally.
* Native-script credentials are read from Ogmios' witness `scripts` when present; not exercised.
* One vote package per `kh` is accepted by `vote cosign`: the latest one.
* Withdraw redeemers are matched to reward accounts in the ledger's order of the withdrawals map
  (network, then script credentials before key credentials, then hash bytes; read in the
  cardano-ledger master source of 2026-09, while the devnet's node embeds an earlier release).
  The demo puts a transaction with two script withdrawals on chain whose order by bytes differs
  from the order of Ogmios' JSON object (the ledger accepted it, and the tally attributed both
  redeemers correctly); its block is the test data of a collector unit test.
* Anchors are fetched only over `http://` (no TLS; `https://`, IPFS and `file://` documents must be
  in the local anchor store) and only for actions that can attach to the survey; the devnet's
  bootstrap proposal (`https://`, another expiry) is reported as "not fetched". The anchor server
  binds 127.0.0.1 only.
* Label-17 metadata is accepted only when Yaci Store's bytes reproduce the transaction's
  auxiliary-data hash in one of the three script-free shapes; a response whose auxiliary data also
  holds scripts is left out (reported). This devnet's Yaci Store keeps no transaction CBOR
  (`/txs/{h}/cbor` answers 404), so there is no byte-exact fallback.
* Sealed (tlock) surveys and multi-attestation redeemers (relaying several voters in one
  transaction) are not supported by the commands, although the tally reads both.
