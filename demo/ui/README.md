# Web UI for live demos

A local web app on top of `pop` and the devnet, with one screen per actor: issuer, voter, relayer,
governance, results and attacks. It is meant for presenting the proof of concept live and for
screenshots ([`docs/screenshots/ui/`](../../docs/screenshots/ui)).

The UI only orchestrates and displays. Every button runs the commands that
[`demo/run-demo.sh`](../run-demo.sh) runs: the `pop` binary, the devnet scripts, `cardano-cli`
and the demo's adversary helpers, with real Groth16 proofs and real devnet transactions. Each
action's exact command lines and their output are in the *Commands* drawer (the *Commands*
button in the sidebar).

```sh
python3 demo/ui/server.py      # http://127.0.0.1:8765; POP_UI_PORT changes the port
```

Requirements: those of the demo ([`demo/README.md`](../README.md#how-to-run)): the devnet
installed with `devnet/install.sh` (natively on macOS arm64 or Linux x86_64), Rust, Aiken v1.1.24,
Node.js and the Groth16 keys in `artifacts/keys`; on any other platform, the Docker image
([below](#on-another-machine-or-in-docker)). The server needs Python 3.9 or later and the standard
library only; the page is plain HTML, CSS and JavaScript with no build step and no network access
(no CDN; its one typeface is bundled, see [Typeface](#typeface)). `Ctrl-C` stops the server; a
running devnet keeps running (stop it on Setup, or with `devnet/stop.sh`).

Contents: [Running a demo](#running-a-demo) ·
[On another machine or in Docker](#on-another-machine-or-in-docker) · [Screens](#screens) ·
[Buttons and commands](#buttons-and-commands) · [Where the values come from](#where-the-values-come-from) ·
[Isolation and reset](#isolation-and-reset) · [Security](#security) · [Typeface](#typeface) ·
[Tested](#tested) · [Limitations](#limitations)

## Running a demo

1. Open <http://127.0.0.1:8765/> and click **Prepare scenario** on Setup (step 1 in the sidebar).
   It runs what `run-demo.sh` sections 0 to 5 do: a fresh devnet, the CLI build, `pop setup`,
   `pop onchain build`, the funder wallet and the deployment; the issuer's registration; the
   holders' credentials, with Mallory refused; the DReps' registration and delegation; the survey
   and the Info action in one epoch (tried up to three times, as the script does); the DRep votes.
   It took 75–79 s in the test runs on this machine where it was timed. The eight steps can also
   be run one at a time.
2. On the **Voter** screen, take Alice through her vote: *Generate proof*, *Send to relayer*,
   *Co-sign as kh*, *Relayer: submit*. *Run all four steps* does the same in one action, for the
   other persons. Frank's *Generate proof* shows `pop vote prepare`'s refusal.
3. *Change my answer* on a voter who has voted (a new response by the same key, no new proof).
4. On the **Attacks** screen: the Sybil, Bob's second key, the two forged attestations and the
   issuer keys of small order.
5. On **Results**, *Wait for the stake snapshot, then tally*. A new DRep delegation counts only
   from the next epoch boundary (5-minute epochs), so the wait can take up to about 5 minutes;
   the screen counts down to it, and *Stop waiting* stops the wait.

The sidebar numbers the screens in this order (Setup, Issuer, Voter, Relayer, Governance, Results,
Attacks) and marks each one done once its part of the scenario is; the first one not done has a
ring.

The survey of a fresh scenario stays open until the end of its `end_epoch`, 30 to 35 minutes after
it was created; after that `pop` refuses new votes, and *Reset scenario* or *Prepare scenario*
starts over.

URL parameters: `#/<screen>` opens a screen (`#/setup`, also `#/overview`, `#/issuer`,
`#/voter/alice` … `#/voter/mallory`, `#/relayer`, `#/governance`, `#/results`, `#/attacks`;
`#/results/audit` opens the Results screen's technical details at the audit); `?theme=light` or
`?theme=dark` pins the theme (light by default; the button in the sidebar's footer toggles it and
the browser remembers the choice); `?console=open` opens the *Commands* drawer; `?shot=1` is the
screenshot mode described under [Tested](#tested).

## On another machine or in Docker

The server listens on 127.0.0.1 and has no authentication, so do not expose it to a network. To
run the demo on a remote Linux machine and show it in a local browser, start the server there as
above and forward the port over SSH from the local machine:

```sh
ssh -L 8765:127.0.0.1:8765 user@linux-host    # then open http://127.0.0.1:8765/ locally
```

Use the same port number on both ends: the server accepts only the `Host` headers
`127.0.0.1:<port>` and `localhost:<port>` of its own port (to use another port, start it with
`POP_UI_PORT=<port>` and forward that port). Remember that the devnet's own services listen on all
interfaces of that machine ([`devnet/README.md`](../../devnet/README.md#ports-and-endpoints)).

`POP_UI_BIND` sets the listening address (default `127.0.0.1`). The Docker image
([Getting started, "Docker"](../../docs/GETTING-STARTED.md#docker)) sets `POP_UI_BIND=0.0.0.0` inside the container,
because Docker forwards a published port to the container's network interface, not to its
loopback; publish it on the host's loopback only (`-p 127.0.0.1:8765:8765`). The `Host` and CSRF
checks are the same for every bind address; the server prints a warning when it listens on a
non-loopback address.

## Screens

A sidebar on the left lists the seven screens in demo order. Its footer shows the action that is
running (with *Stop waiting* during the waits), the *Commands* button with the number of actions
run so far, the devnet's state with its epoch and the time to the epoch's end (block and slot on
hover), the time left in the UTC day (highlighted in the last 20 minutes), and the light/dark
switch. Below 1100 px the sidebar becomes a bar at the top.

Each screen leads with one sentence and at most one primary action. Hashes, commands, sources and
longer explanations are behind *Technical details* (or a small (i) toggle), except where they are
the point, such as the relayer's fee and pop_attest's share of the CPU limit. The persons have
pastel avatars with their initial; the issuer, the relayer and the two DReps (a whale and a
minnow) have small glyph avatars. Two colours carry meaning: marigold for the people (one person,
one vote) and deep blue for the stake.

| screen | what it shows |
|---|---|
| **1 Setup** | *Prepare scenario*, *Stop the devnet*, *Reset scenario* and the preparation's progress, with the running command and its last output line while it runs; the flow diagram (issuer, voter, relayer and DReps to the chain with `issuer_registry`, `pop_attest`, the label-17 response and the Info action, then the tally); *Preparation*: the eight steps, each with *Run*; *The demo*: the checklist of votes, attacks and tally; in the technical details, the deployment facts from the UI's deployment file (the two script hashes, the unapplied template, `circuit_id`, addresses, reference scripts, the chain it was deployed on, the compiler) |
| **2 Issuer** | The Mock National ID Authority's registry entry read from the chain, as the three checks it passed (key on the curve and not of small order, the one PRF base `H(ipk)`, the authorization), with the NFT, `ipk`, `H(ipk)`, admin key hash, `info`, revocation root, registration transaction and UTxO in the technical details; *Applicant check*: the mock PAV oracle (one PRF key per national id), the pending and refused requests with *Issue credential* or *Try again* (Mallory's request for Alice's national id shows the issuer's refusal), and `P_U` per national id in the technical details; *Credentials issued*: holder, national id, `adult_since`, expiry and eligibility today (revocation ids, day numbers and admission in the technical details) |
| **3 Voter** | A person picker (Alice … Mallory, with voted, refused, under 18 or no credential). The credential as a compact identity card: the four attributes checked in the proof and never revealed (`adult_since`, expiry, the holder key, the pseudonym; the (i) toggle says how the proof checks them), the attributes the proof does not use (name, date of birth, citizenship; `revocation_id` reserved) and the issuer's signature. *What the chain sees*: the proof's public inputs (SPEC §5.2: the issuer key's x, the statement, the nullifier, `H(ipk)`, `H(ctx)` and today), with their values in the technical details. The survey question with *Generate proof* and *Run all four steps*; then the four steps, each folded to its key facts once done: *Prove personhood* (live progress while proving, then the proof size, the proving time and the UTC day it is valid on), *The relayer builds the transaction* (*Send to relayer*; then the fee and pop_attest's share of the CPU limit), *Check and co-sign* (the items the voter signs: the transaction, the attestation as the redeemer of the withdrawal from `pop_attest`'s reward account, `kh` among the required signers, the label-17 Keyholder response by `[0, kh]`, the validity interval and its TTL, the fee; *Co-sign as kh*), *On chain* (*Relayer: submit*; then the block). One *Technical details* for the vote holds `kh`, the nullifier, the package, the times, the transaction id, the execution units and sizes. Frank shows the refusal; Mallory shows the issuer's refusal; a voter who has voted can change the answer; *Earlier* lists the older rounds |
| **4 Relayer** | *Transactions*: every transaction the relayer built, with its kind, fee in ADA, `pop_attest`'s share of the per-transaction CPU limit (10×10⁹ steps) and status (lovelace, size, CPU steps and memory, and the packages received with `kh`, nullifier, day and status in the technical details); *Waiting at the relayer*, when packages are not yet on chain, with *Build* and *Submit*; the wallet (balance, UTxOs; address in the technical details); what a relayer can and cannot do |
| **5 Governance** | The survey read back from the chain (question, options, roles, end epoch, CIP-179 v5 validity) with key 9 as three checks (the accepted issuer on chain and authorized; the verifier, `circuit_id` and registry policy matching this deployment; the Sybil model); the Info action (title, proposal and expiry epochs, the `body.cip179` survey link; action id, anchor URL and hash and abstract in the technical details); the DReps with their stake (voting power), ledger vote and survey answer (DRep id, vote transaction and exact stake in the technical details) |
| **6 Results** | The outcome in one sentence ("The stake says No. The people say Yes."), the report's status and whether `pop tally --offline` reproduced it. People beside stake: one figure per counted person, grouped by answer (the majority solid, the others outlined), next to one bar of the DReps' stake in ADA with a segment per answer and the DReps below it; a quieter row with the raw CIP-179 Keyholder count without the personhood rule, one key per figure. In the technical details: the counts per answer (persons, keys, stake), the personhood rule's acceptance, the stake source, the attestation audit (binding, superseded, ignored) and every Keyholder response with what CIP-179 v5 and the personhood rule did with it; *Open the full report* opens the HTML report `pop tally` wrote. Before the DReps are in the stake distribution: *Waiting for the epoch boundary* with a countdown. When a tally first appears, the figures step in one by one and the stake bar fills (once; not with reduced motion or in screenshot mode) |
| **7 Attacks** | Four cards: a Sybil (a plain Keyholder answer without an attestation: counted by CIP-179, excluded by the personhood rule); a double vote (Bob attests a second key with the same nullifier, which supersedes the first); two forged attestations reusing Carol's package (another required signer; the nullifier plus `q`), both refused by `pop_attest` when the relayer builds them; Register transactions for issuer keys of small order, refused by `issuer_registry`, with the offline replay. Each card says what was tried and what happened; the refusal messages, the replay and the commands' sources are in its technical details; the outcomes that depend on the tally appear once the tally confirms them |

The person names in the Results tables ("demo legend") come from the UI's own records of who ran
which `pop vote prepare`. The tally knows only keys and nullifiers.

## Buttons and commands

`pop` stands for `target/release/pop --state demo/ui/state --deployment
demo/ui/state/deploy/deployment.json`, and `cardano-cli` for the devnet's
`devnet/.home/cardano-node/bin/cardano-cli`; every command runs in the repository root. `S` is
the survey reference and `A` the Info action.

| button | commands |
|---|---|
| Setup: *Prepare scenario* | steps 1 to 8 below, in order (each step also has its own *Run* under *Preparation*) |
| 1 *Start a fresh devnet* | `devnet/stop.sh`; delete `demo/ui/state` (keeping the action logs); `devnet/start.sh`; `pop chain tip` |
| 2 *Build the CLI and keep the Groth16 keys* | `cargo build --release -p pop-cli`; `pop --version`; `pop setup` |
| 3 *Build and deploy the on-chain scripts* | `pop onchain build`; `pop wallet new funder`; `pop wallet fund funder 1000`; `pop deploy --funder funder` |
| 4 *Register the issuer* | `pop issuer init mock-nid`; `pop wallet fund mock-nid-admin 100`; `pop issuer register mock-nid`; `cardano-cli conway query utxo --address <registry address> --output-json` |
| 5 *Issue credentials* | for Alice … Frank: `pop holder init`, `pop holder request <name> --issuer mock-nid --full-name … --dob … --citizenship 1 --id NID-00n`, `pop issuer issue mock-nid --request …`, `pop holder accept … --credential …`; for Mallory: `holder init`, `holder request … --id NID-001`, `issuer issue` (must be refused: "PAV oracle: identifier already holds a credential for another PRF key") |
| 6 *Register the DReps* | `pop wallet new whale`, `… minnow`; `pop wallet fund whale 9000`, `… minnow 300`; `pop drep register whale`, `… minnow` |
| 7 *Create the survey and the Info action* | `pop wallet new owner`, `… proposer`, `… relayer`; `pop wallet fund owner 100`, `proposer 300`, `relayer 500` and twice `relayer 100`; `pop wallet show relayer`; up to three times `pop survey create --owner owner --spec demo/fixtures/pilot-survey.json --min-epoch-slots 150` and `pop gov info-action --proposer proposer --survey S`; `pop survey show S` |
| 8 *DReps vote on the Info action* | `pop drep vote whale --action A --vote no --survey-response '{"survey": "S", "answers": {"0": "No"}}'`; the same for Minnow with `yes` / `Yes` |
| Issuer: *Issue credential*, *Try again* | step 5's commands for one person |
| Voter: *Generate proof* | `pop vote prepare <person> --survey S --issuer mock-nid --answers '{"0": "<answer>"}'` (Frank: must be refused: "does not make the holder eligible on day") |
| Voter: *Send to relayer*; Relayer: *Build* | `pop relay build relayer --package demo/ui/state/packages/pkg-….json`; `cardano-cli debug transaction view --tx-body-file <body>` |
| Voter: *Co-sign as kh* | `pop vote cosign <person> --tx <body>` |
| Voter: *Relayer: submit*; Relayer: *Submit* | `pop relay submit relayer --tx <body> --witness <witness>`; `pop wallet show relayer` |
| Voter: *Run all four steps* | *Generate proof*, *Send to relayer*, *Co-sign as kh* and *Relayer: submit* |
| Voter: *Change my answer* | `pop vote change <person> --survey S --answers '{"0": "<answer>"}'`; then the same build, co-sign and submit (*Change in one go* runs all four) |
| Relayer: *Refresh wallet*, *Fund +100 ADA* | `pop wallet show relayer`; `pop wallet fund relayer 100` |
| Governance: *Query the DRep stake distribution* | `cardano-cli conway query drep-stake-distribution --all-dreps --testnet-magic 42 --output-json`, and Yaci Store's `GET /governance-state/dreps` |
| Results: *Run the tally* | `pop tally --survey S`; `pop tally --offline demo/ui/state/reports/<survey>` |
| Results: *Wait for the stake snapshot, then tally* | as run-demo.sh: every 10 s, at most 15 minutes, the stake query above until the node's distribution has both DReps (Whale's stake above Minnow's, both positive) and Yaci Store agrees; then *Run the tally*. *Stop waiting* stops the wait |
| Results: *Open the full report* | serves the `report.html` that `pop tally` wrote |
| Attacks: *Send the Sybil response* | `pop wallet new sybil1`; `pop wallet fund sybil1 50`; `python3 demo/lib/adversary.py plain-response --survey S --kh <kh> --option 0 --out …`; `cardano-cli conway query utxo`, `conway transaction build`, `sign`, `txid`, `submit`; the waits of run-demo.sh (`query utxo --tx-in`, Yaci Store `GET /txs/<id>`); `cardano-cli debug transaction view` |
| Attacks: *Bob votes Yes with a second key* | `pop vote prepare bob … --new-key`, then build, co-sign and submit |
| Attacks: *Try both forgeries* | `pop relay build relayer --package <Carol's package>`; `cardano-cli conway transaction build` with that build's arguments and the relayer's key hash as the required signer (must be refused); `python3 demo/lib/adversary.py tamper-redeemer --package … --bump q`; `cardano-cli conway transaction build` with the tampered redeemer (must be refused) |
| Attacks: *Try the small-order Registers* | `pop wallet new squatter`; `pop wallet fund squatter 20`; `cardano-cli conway query utxo` (the seed) and `query protocol-parameters`; for `prime`, `identity`, `order2`: `python3 demo/lib/adversary.py register-entry --key …` and `cardano-cli conway transaction build` (the control must pass, both small-order keys must be refused by `issuer_registry`'s minting purpose); the registry address's UTxOs; `python3 demo/lib/small_order_replay.py <dir>` |
| Setup: *Stop the devnet* | `devnet/stop.sh` |
| Setup: *Reset scenario* | `devnet/stop.sh`; delete `demo/ui/state` |
| *Wait for the next UTC day* (offered near midnight) | waits until 15 s after 00:00 UTC, as run-demo.sh does |
| *Stop waiting* (Results, and the sidebar while a wait runs) | no command: `POST /api/cancel` stops the wait for the stake snapshot or the next UTC day |

The refusals are checked the way run-demo.sh checks them: an expected refusal passes only if the
command fails with its own message, so that a crash is not taken for the refusal.

### Differences from run-demo.sh

* The UI scenario does not include run-demo.sh's two regression transactions (Erin's second key in a
  transaction with a second, always-succeeding script withdrawal, and Dave's phase-2-invalid
  transaction), the Ogmios block capture, the cost table or `lib/check_report.py`. The persons'
  result and the stake-weighted result are the same as in the demo (one person one vote Yes 3 / No 2
  over 5 persons; stake-weighted No). Without Erin's second key, the raw CIP-179 Keyholder count is
  Yes 4 / No 3 over 7 keys instead of the demo's 4 / 4 over 8.
* The relayer gets two more 100 ADA UTxOs. `pop relay build` reserves the inputs of a build until it
  is submitted or expires (up to 600 slots), and the forgery step leaves such a build, so with one
  UTxO the next vote would wait.
* The small-order Registers run from the Attacks screen, not during the preparation.
* The holders' `--full-name` is capitalized (`Alice`); it is a hidden attribute.

## Where the values come from

Every value on the pages comes from one of these sources; nothing is recomputed in the UI except
formatting (hex shortening, day numbers as dates, lovelace as ADA, ADA rounded to 0.1 on the
Results and Governance screens, percentages, the number of national ids the PAV oracle lists) and the demo's
reading of an outcome (the strictly larger of Yes and No, as `lib/check_report.py` reads it), which
also decides which figures and which segment of the stake bar are drawn solid.

| values | source |
|---|---|
| devnet state, block, epoch, slot, slots to the epoch's end, UTC day | `devnet/status.sh --quiet` and `pop chain tip`, every 3 s while a page is open; slot and epoch length from `devnet/slot.py info` |
| the sidebar's done marks | the preparation steps and the checklist in the UI's state (`/api/state`); for the Relayer, also whether every package it received is on chain |
| deployment facts | `demo/ui/state/deploy/deployment.json` (`pop onchain build`, `pop deploy`) |
| registry entry: `ipk`, `H(ipk)`, admin, `info`, revocation root | the inline datum in `cardano-cli conway query utxo --address <registry address> --output-json`, the query `pop issuer register` makes to read the entry back. cardano-cli prints the 255-bit integers in exponent notation with every digit; they are read exactly (a float would corrupt them) |
| NFT, seed, registration, PAV records, credentials, requests | pop's files `issuers/mock-nid/{registry,issuer,pav}.json`, `holders/<name>/{requests,credentials}/mock-nid.json`, and the output of `pop issuer issue` and `pop holder accept` |
| `kh`, nullifier, today, proving-key load and proving times | `pop vote prepare` (stdout and its progress lines on stderr) |
| proof size, redeemer size, hint counter, label-17 size | the package file `pop vote prepare` wrote |
| transaction id, validity, TTL | `pop relay build` and its `validity.json` |
| fee, execution units, withdrawal, required signers, validity range, the response's role and answer | `cardano-cli debug transaction view` of the body `pop relay build` wrote (offline, as `demo/lib/tx_costs.py` reads signed transactions) |
| the per-transaction CPU limit | `maxTxExecutionUnits` in a `protocol-parameters.json` that pop wrote |
| block, slot, confirmation time, signed size | `pop relay submit` and its `signed.json` |
| survey definition, key 9 | `pop survey show` |
| Info action and anchor | `pop gov info-action`, its record `gov/<action>.json` and the anchor document it wrote |
| DRep ids, votes, survey answers | `wallets/<name>/drep.json`, `pop drep register`, `pop drep vote` |
| DRep stake | the tally's `ledger.json`, or before the tally the stake query above |
| results, audit, responses, exclusions, status | `report.json` and `ledger.json` from `pop tally`; the reproduction from `pop tally --offline` |
| attacks | the commands' own output: the refusal messages, `adversary.py register-entry`'s rule evaluation, the replay's summary |

## Isolation and reset

* pop runs with `--state demo/ui/state` and `--deployment demo/ui/state/deploy/deployment.json`.
  `pop onchain build` writes its build copy of `onchain/` and the script files next to the
  deployment file, in `demo/ui/state/deploy/`; nothing is written to `deploy/`, `demo/state/`,
  `demo/output/`, `artifacts/` or `onchain/` (checked: SHA-256 and modification times of every file
  there were unchanged after the test runs). `pop setup` writes into `artifacts/keys` only when a
  key file or `vk.json` is missing; the preparation refuses to start without the two key files, as
  run-demo.sh does.
* The UI's own files are in `demo/ui/state/ui/`: `journal.json` (what pop printed that no state file
  keeps: refusals, timings, confirmations, which person made which package), the action logs
  `jobs/*.json`, the registry query and the attack artifacts. `demo/ui/state/` holds secret keys of
  devnet test wallets; it is ignored by git (root `.gitignore`, and pop's own `.gitignore` in it).
* *Reset scenario* stops the devnet and deletes `demo/ui/state`. *Prepare scenario* and step 1
  start a fresh devnet and clear the state too (keeping the action logs).
* The UI uses this checkout's devnet, the same one `run-demo.sh` uses (same ports, same
  `/tmp/pop-ydk` link). Running `run-demo.sh` stops and restarts it, which ends the UI's scenario; the
  UI then reports that the running chain is not the one the scenario was prepared on.

## Security

* The server listens on 127.0.0.1 (unless `POP_UI_BIND` says otherwise, as in the Docker image)
  and rejects requests whose `Host` header is not `127.0.0.1:<port>` or `localhost:<port>` (DNS
  rebinding), whatever the bind address. It has no authentication: whoever can connect to the port
  can run the demo's actions.
* Every POST must carry `X-Pop-UI: 1` and `Content-Type: application/json`, and an `Origin`, if
  present, must be the UI's own; the server sends no CORS headers, so other sites cannot call it.
* Commands are argument lists built from constants and whitelisted values: the person (one of the
  seven names), the answer (one of the survey's options, at most 32 letters, digits, spaces, hyphens
  or underscores), the step name, a
  package file name that matches `pkg-<16 hex digits>.json` and belongs to a voter. No input reaches
  a shell. `devnet/env.sh` is read once at start by a constant `bash` script that receives the file
  path as an argument.
* Pages are served with a Content-Security-Policy (scripts and fonts only from the server itself)
  and `X-Frame-Options: DENY`; the page inserts all data as text, never as HTML, and loads nothing
  from elsewhere. The server serves four static files by name (`index.html`, `app.js`, `style.css`
  and the font). The tally's HTML report is served with a policy that allows no scripts.
* Only one action runs at a time; another request gets HTTP 409 with the running action's name.

## Typeface

The page uses one typeface, [Figtree](https://github.com/erikdkennedy/figtree) by Erik Kennedy,
version 2.001, as a variable font (weights 300 to 900): `static/fonts/Figtree-Variable.woff2`, the
foundry's file unmodified. It is licensed under the SIL Open Font License 1.1, whose text is in
`static/fonts/OFL.txt`; `static/fonts/SOURCE.txt` records where it was downloaded from (repository,
commit and URL) and its SHA-256. Bundling it makes the page look the same on macOS and Linux and
needs no network. Hashes and commands use the system's monospace font (`ui-monospace`, SF Mono,
Menlo, DejaVu Sans Mono or Liberation Mono, whichever is installed).

## Tested

On 2026-10-06 on this machine (macOS 27.0.1 on Apple M4, Python 3.14.8, Chrome 153), driving the
server's HTTP API: four complete runs of the scenario (reset, prepare, the five votes, Frank's
refusal, Alice's change, Bob's second key, the Sybil, the two forgeries, the small-order Registers,
the wait for the stake snapshot, the tally), and one debugging run before them. Every run gave one
person one vote Yes 3 / No 2 over 5 persons, the stake-weighted vote No (Whale 8,995.616550 ADA
against Minnow 295.616902 ADA, from the node's distribution, Yaci Store agreeing), the raw CIP-179
Keyholder count Yes 4 / No 3 over 7 keys, and `pop tally --offline` reproduced each report byte
for byte. In the last run (05:58–06:03 UTC) 6 of 6 attestations were accepted, and it took 5 min
30 s from *Reset scenario* to the last screenshot, of which about 141 s were the wait for the
epoch boundary. Also checked: the busy response while
the preparation ran, stopping a wait, *Reset scenario*, the security checks above (wrong `Host`,
missing header, foreign `Origin`, unknown action, a person or answer outside the whitelist), the
midnight guard with a patched clock, and the read-only endpoints under Python 3.9.6.

On 2026-10-07 the same scenario, driven the same way, passed on Linux: in an Ubuntu 24.04 container
(`linux/amd64`, the Apple M4's Rosetta translating the x86_64 code), with the server on its default
127.0.0.1, the security checks above, reset, prepare (90.5 s), the five votes (16–20 s each, the
proofs being slower under emulation), Frank's and Mallory's refusals, Alice's change, Bob's second
key, the Sybil, the forgeries, the small-order Registers and the wait for the stake snapshot with
the tally (89 s) took 333 s and gave the same results as above, the report reproduced by
`pop tally --offline`. A first attempt had failed in the preparation: with another container's
`cargo test` using every core, Yaci Store started after yaci-cli had stopped waiting for it, and
`devnet/start.sh` waited for a log line that then never comes (fixed since in `devnet/lib.sh`,
[`devnet/README.md`](../../devnet/README.md#scripts)). The Docker image was tested the same day
from the macOS host: `docker run --rm -d --platform linux/amd64 -p 127.0.0.1:8765:8765
cardano-pop`, then `curl` against
http://127.0.0.1:8765 (the `Host` and CSRF checks; prepare, 103 s; the five votes, 17–27 s each;
the wait for the stake snapshot and the tally, 115 s: Yes 3 / No 2 over 5 persons, stake-weighted
No, reproduced by `pop tally --offline`), a headless-Chrome screenshot of the Results screen, and
SIGINT to the container, as Ctrl-C sends it, which stopped and removed it within 1 s.

On 2026-10-07, after the redesign of the page (same machine, Python 3.14.8, Chrome 153), driving the
server's HTTP API: three complete runs of the scenario (prepare; Alice step by step; Bob, Carol,
Dave and Erin with *Run all four steps*; Frank's refusal; Alice's change; Bob's second key; the
Sybil; the two forgeries; the small-order Registers; the wait for the stake snapshot and the
tally). All three gave one person one vote Yes 3 / No 2 over 5 persons, the stake-weighted vote No
(Whale 8,995.616550 ADA against Minnow 295.616902 ADA, complete, Yaci Store agreeing), the raw
CIP-179 Keyholder count Yes 4 / No 3 over 7 keys and 6 of 6 attestations accepted, with Mallory
refused by the issuer and Frank by `pop vote prepare`; `pop tally --offline` reproduced each report
byte for byte. In the last run (03:44–03:50 UTC) the preparation took 77.5 s, each vote with *Run
all four steps* 9.6 to 9.9 s, and the wait for the stake snapshot with the tally 143 s; *Reset
scenario* was run after it (and *Stop the devnet* after the run before). Also checked: the security
checks above and the busy response; that the server serves only its four static files (the font as
`font/woff2` under the same policy; the licence files and `..` paths get 404); the static files and
the API's read-only endpoints under Python 3.9.6; with Chrome's network log, that the page requests
nothing outside its own origin on any screen; the theme switch and `?theme=`, `?console=open`, the
drawer's Escape key and focus return, a hash's copy button, the error toast of a refused action,
that an open *Technical details* and the keyboard focus survive the page's re-rendering, the Results
animation and its absence with `prefers-reduced-motion`; the layout at 390, 1024, 1280, 1440 and
1920 px, and the dark theme at 1440 px.

The screenshots in `docs/screenshots/ui/` and `docs/screenshots/flow.png` were taken with headless
Chrome 153 during that last run, over the DevTools protocol, at 1440 px width with the light theme
pinned (`?theme=light`; 15 in dark). In screenshot mode (`?shot=1`) the page polls until the data is
in, waits for the font, marks itself ready (`data-ready` on the root element) and stays idle, with
no animation; each capture was taken once it was ready. Headless Chrome 153 captures a scrolled
page as a blank image, so the page never scrolls in screenshot mode (it reports where an anchor
such as `#/results/audit` is, in `data-anchor-top`); long screens were captured with a viewport as
tall as the page. The audit (11) is a capture of the `#audit` element after `#/results/audit` opened
its technical details; `flow.png` is a capture of the Setup screen's `#flow` section, laid out
1348 px wide for it by a style added during the capture (1380 px with the margin).

## Limitations

* One action at a time. Only the waits (the stake snapshot, the next UTC day) can be stopped; a
  running pop command always finishes.
* The page polls the server (every 0.8 s while an action runs, 2 s otherwise); there is no
  push channel. A closed page does not stop an action.
* Local and single-user: no accounts, and no protection against other local users of the machine.
  The devnet's own services listen on all interfaces ([`devnet/README.md`](../../devnet/README.md#ports-and-endpoints)).
* Near UTC midnight a vote would carry an attestation valid only until 00:00 UTC. Within 20 minutes
  of midnight the server refuses *Generate proof* and offers to wait for the next day or to go ahead
  anyway (as run-demo.sh, which waits). This path was tested with a patched clock, not live.
* The scenario's survey closes at the end of its `end_epoch`, about 30 minutes after it was created
  on the devnet; then start over.
* The UI does not run `demo/lib/check_report.py`, whose assertions include the regression
  transactions the UI does not make. The outcomes on the Results screen are the report's numbers.
* Only Chrome was used (headless, for the screenshots and the checks under [Tested](#tested)); other
  browsers were not tested. The layout is designed for 1280–1920 px and was checked at 390, 1024,
  1280, 1440 and 1920 px: the two-column screens stack below 1200 px, and the sidebar becomes a bar
  at the top below 1100 px. On a phone the flow diagram scrolls sideways inside its card.
* The devnet, and therefore the UI, runs natively on macOS on Apple silicon and on Linux x86_64;
  on other platforms in the Docker image ([Getting started, "Docker"](../../docs/GETTING-STARTED.md#docker)).
