# Local Cardano devnet for the PoC (no Docker)

A disposable single-node Cardano network for the personhood-gated CIP-179 PoC (`docs/SPEC.md`),
built on the npm distribution of **Yaci DevKit 0.12.0-beta5** and run natively on the two platforms
for which that package ships `yaci-cli`, macOS arm64 and Linux x86_64 (`lib.sh` detects the platform
as `POP_PLATFORM`, `macos-arm64` or `linux-x64`, and refuses any other, pointing to the Docker image
of the repository's `Dockerfile`):

| component | version | notes |
|---|---|---|
| cardano-node, cardano-cli, cardano-submit-api | 11.0.1 / 11.0.0.0 | macOS: the x86_64 macOS build under Rosetta 2 (the DevKit forces it); Linux: the linux-amd64 build |
| ledger | Conway, protocol version 11.0 | same as mainnet (Koios, epoch 659) |
| Ogmios | 7.0.0 | aarch64-macos or x86_64-linux build; JSON-RPC over HTTP and WebSocket |
| Kupo | 2.12.0 | aarch64-macos or x86_64-linux build; indexes every output (`--match *`) |
| Yaci Store | 2.0.1-devkit (native, n2c) | Blockfrost-like REST API; script evaluation through Ogmios |
| Yano | 0.1.0-pre6 | only during bootstrap (companion mode), then stopped |

Everything was verified on fresh chains in this repository on macOS arm64; see
[VERIFIED.md](VERIFIED.md) (end-to-end: 28 PASS, 0 FAIL, 15 OBSERVED; lifecycle regression tests:
13 PASS, 0 FAIL; every raw output included). What was run on Linux x86_64 is listed in the
repository README's platform table ([Requirements](../docs/GETTING-STARTED.md#requirements)).

## Quick start

```sh
cd devnet
./install.sh                      # idempotent; downloads only what is missing (2.6 GB installed)
./start.sh                        # fresh chain, ready in 32-38 s (measured)
source env.sh                     # client variables (bash or zsh)
$CARDANO_CLI query tip            # uses CARDANO_NODE_SOCKET_PATH, --testnet-magic 42 implied
./topup.sh addr_test1... 1000     # faucet: 1000 ADA, waits for confirmation
./status.sh                       # processes, ports, health, chain time
./stop.sh                         # kills the whole process tree
```

`./start.sh` always creates a **new** chain (new genesis, empty indexers). To continue a stopped
chain use `./start.sh --resume` (only within one hour, see [Stability window](#stability-window)).

## Requirements

- One of the two platforms the scripts accept (`install.sh` checks the prerequisites):
  - macOS on Apple silicon, with Rosetta 2 (`softwareupdate --install-rosetta`), because the
    DevKit's cardano-node for macOS is an x86_64 build;
  - Linux on x86_64 with glibc >= 2.34 (yaci-cli 0.12.0-beta5, Yaci Store 2.0.1 and Yano
    0.1.0-pre6 need `GLIBC_2.34`, by `objdump -T`; cardano-node, Ogmios and Kupo are statically
    linked; Ubuntu 22.04 or later, Debian 12 or later; musl systems such as Alpine cannot run the
    DevKit's programs).
  Other platforms (Linux arm64, Intel macOS, Windows) use the repository's Docker image.
- `bash` (macOS `/bin/bash` 3.2 is fine), `curl`, `python3` >= 3.9, `lsof`, `ps` (procps on Linux);
  `npm` for the first install (the package declares Node >= 20.8); `node` with the global
  `WebSocket` (Node >= 22) for `verify/ogmios_block.mjs`. Verified on macOS with bash 3.2.57,
  Python 3.14.8, Node 24.13.0, npm 11.11.0; on Linux with bash 5.2.21 and 5.1.16, Python 3.12.3
  and 3.10.12, Node 22.23.3 with npm 10.9.9, procps 4.0.4 and 3.3.17, lsof 4.95.0 and 4.93.2
  (Ubuntu 24.04 and 22.04).
- Disk (measured): on macOS about 2.6 GB, `.home` 2.3 GB (node bundle 864 MB, Yaci Store 687 MB,
  Yano 300 MB, Kupo 246 MB, Ogmios 219 MB) and `node_modules` 324 MB; on Linux about 2.8 GB,
  `.home` 2.5 GB (node bundle 870 MB, Yaci Store 886 MB, Yano 335 MB, Kupo 199 MB, Ogmios
  190 MB) and `node_modules` 321 MB; chain data about 10 MB per chain.
- Free TCP ports 1337, 1442, 3001, 8080, 8090, 10000.
- No checkout path with spaces or commas (the path is passed in a Spring `config.import` list).

## Layout

| path | what |
|---|---|
| `env.sh` | sourceable client environment (below); exports variables only |
| `lib.sh` | helpers shared by the scripts (not for users) |
| `procs.py` | decides which processes belong to the devnet (used by `lib.sh`; `./procs.py table` lists them with the rule that matched) |
| `install.sh`, `start.sh`, `stop.sh`, `reset.sh`, `status.sh`, `topup.sh` | lifecycle scripts |
| `slot.py` | slot <-> POSIX time from the running chain's genesis; SPEC §6.2 validity windows |
| `config/devnet.properties` | demo overrides of the DevKit defaults (genesis, limits, component versions) |
| `config/fresh.cmds`, `config/resume.cmds` | yaci-cli command scripts used by `start.sh` (epoch length lives here) |
| `package.json`, `package-lock.json` | npm pin: `@bloxbean/yaci-devkit` 0.12.0-beta5 exactly |
| `node_modules/` | the npm install (ignored by git) |
| `.home/` | `YACI_CLI_HOME`: binaries, components, chain data (ignored by git); `.home/run/` holds the scripts' state: `last-start.json`, `last-stop.json`, `devnet.pgid`, `lifecycle.lock` |
| `.userhome/` | `HOME` given to the devnet process tree, so nothing touches `~` (stays empty) |
| `logs/` | `yaci-cli-<UTC>.log` per start (`yaci-cli.log` = latest), verification runs (ignored by git) |
| `verify/` | end-to-end verification (`e2e.sh`), lifecycle regression tests (`lifecycle.sh`, `test_procs.py`), download test, helpers (see below) |
| `reference/yaci-store-api-paths.txt` | the 142 Yaci Store API operations (from `/v3/api-docs`) |

`/tmp/pop-ydk` is a symlink to `.home` (see [Socket path](#socket-path-limit)); the scripts create
it when missing (`/tmp` is cleared on reboot). Override with `POP_YDK_LINK=/tmp/<short>`.

## Scripts

All scripts are idempotent where that makes sense and print timestamped progress on stderr.
`start.sh`, `stop.sh`, `reset.sh` and `install.sh` take the **lifecycle lock** (see
[Concurrent lifecycle commands](#concurrent-lifecycle-commands)): when several shells or agents
share the devnet, a second command waits until the first one has finished, instead of racing it.

**`install.sh`** checks the platform and its prerequisites (Rosetta 2 on macOS, glibc >= 2.34 on
Linux) and the tools; runs `npm ci` from the lock file if the pinned package is missing; creates
the link; if any component is missing (and the devnet is stopped) runs
`yaci-cli download -c node ogmios kupo yaci-store yano` with the same configuration as `start.sh`,
waits for its result line and terminates it (a non-interactive yaci-cli keeps running after its
command); flattens the Ogmios v7 folder and makes it executable; deletes downloaded archives;
prints the versions. A complete install is only verified, nothing downloads.

**`start.sh [--resume] [--timeout S] [--force]`** refuses to run if a devnet is running, deletes
stale yaci-cli pid files, and starts `yaci-cli script config/fresh.cmds` (or `resume.cmds`) in
the background, **in a new session** (its own process group, no controlling terminal; SIGHUP is
ignored as well). Terminal signals therefore never reach the devnet: Ctrl-C during the wait stops
only `start.sh`, which prints that the devnet keeps starting in the background, how to check it
(`./status.sh`) and how to stop it (`./stop.sh`), and exits 130 (143 for SIGTERM); closing the
terminal likewise ends only `start.sh`.
The new session's process group is recorded in `.home/run/devnet.pgid` (and `last-start.json`).
`start.sh` waits (default 300 s; `--timeout` takes a positive integer and is checked before
anything starts) until yaci-cli logged `Yaci Store synced to chain tip` and the health probe
passes three times in a row: node `syncProgress` 100.00, Ogmios connected and synced, Kupo
connected and within 5 slots of the node, Yaci Store within 3 blocks of the node. When Yaci Store
starts more slowly than yaci-cli waits for it (about 60 s), yaci-cli logs `Waited too long. Could
not start Yaci Store`, later `Yaci Store Started`, and never the sync line; `start.sh` then relies
on the health probe alone (seen once on Linux under emulation with every core busy, 2026-10-07; the
stack was healthy, but `start.sh` timed out before this rule). Then it prints the health, the
chain-time summary and the endpoints. `--resume` keeps the chain and refuses if
the stop was longer ago than the stability window (`--force` skips that check); if
`.home/run/last-stop.json` is missing, empty or unparsable it warns that it cannot check the
window and resumes.

**`stop.sh`** saves the tip to `.home/run/last-stop.json` (best effort: written atomically, and a
node that answers without a slot, e.g. one still at genesis, or does not answer at all, leaves no
file and never prevents the stop), sends SIGTERM (twice) then SIGKILL to every devnet process
(yaci-cli, the `sh` wrappers, cardano-node, `tee`, submit-api, Ogmios, Kupo, Yaci Store, Yano) and
to the recorded process group, and deletes the pid files in `.home/pids` and `devnet.pgid`.
Typically done in 1-2 s. Which processes are "devnet processes" is decided by `procs.py`, the same
rule `start.sh` and `status.sh` use:

1. members of the process group recorded in `.home/run/devnet.pgid` (everything yaci-cli starts
   inherits it), trusted only while the group also contains a process matched by rule 2, so a
   group id recycled after a crash or reboot never selects unrelated processes;
2. this checkout's yaci-cli binary, and the long-running component programs under the yaci home
   whose working directory is inside the yaci home (all components run there): `cardano-node run`,
   cardano-submit-api, Ogmios, Kupo, yaci-store-n2c, Yano, except `--version`/`--help` calls;
3. descendants of those (the `sh` wrappers, `tee`).

Client tools are never devnet processes: a `$CARDANO_CLI ...` call (from `env.sh`), a
`cardano-node --version`, a separate node someone runs from the bundle in another directory, or
`tail -f .../node.log` is never killed and never makes a stopped devnet look running. yaci-cli's
pid files are not used to find processes (their PIDs may have been recycled).

**`reset.sh [--timeout S]`** = `stop.sh` + delete the cluster folder + `start.sh` (fresh); its
arguments are checked before anything is stopped. Use it after editing
`config/`. **`reset.sh --in-place`** calls the admin endpoint
`POST /local-cluster/api/admin/devnet/reset` instead: yaci-cli stays up and restarts the node,
submit-api, Ogmios, Kupo and Yaci Store on a new genesis with empty databases (verified: ~30 s,
no data of the old chain left in the node, Kupo or Yaci Store). It reuses the settings yaci-cli
loaded at start, so edits to `config/` are not applied.

**`status.sh [--quiet]`**: exit 0 running and healthy, 1 stopped (prints the remaining resume
window, or "not recorded"), 2 running but unhealthy. It also names a lifecycle command that is in
progress (the holder of the lifecycle lock).

**`topup.sh <addr_test1...> <ada>`**: `POST $ADMIN_URL/local-cluster/api/addresses/topup` with
`{"address","adaAmount"}`; the answer (`{"status": true, "message": "Topup successful"}`) carries
no tx hash, so the script waits (60 s max) until the node shows the balance increase. `<ada>` must
be a positive integer of at most 11 digits; leading zeros are dropped (`007` = 7; the admin API
answers HTTP 500 to a JSON number with leading zeros). Add `--no-wait` to skip the wait.

**`slot.py`** reads the running chain's Shelley genesis (`$SHELLEY_GENESIS`):

```sh
./slot.py info                 # JSON: systemStart, slotLengthMs, epochLength, k, f, windows, now
./slot.py summary              # one line
./slot.py now                  # current slot
./slot.py to-slot <posix_ms>   # floor((t - systemStart_ms) / slotLength_ms)
./slot.py to-posix <slot>      # systemStart_ms + slot * slotLength_ms
./slot.py epoch <slot>
./slot.py day-window <day>     # SPEC §6.2 rule 4: {invalidBeforeMin, invalidHereafterMax, ...}
./slot.py validity [--ttl N]   # today's day number and a usable [invalid_before, invalid_hereafter)
```

The conversion is exact on this devnet because every era starts at slot 0 with 1000 ms slots
(Ogmios `eraSummaries`); it agrees with `cardano-cli query slot-number` (VERIFIED.md, `slots.*`).
Per SPEC §6.2, a validity bound at slot `s` reaches a Plutus V3 script as POSIX time
`to-posix(s)` and the upper bound (`invalid_hereafter`) is exclusive; `pop_attest`'s day-window
check has since run on this devnet in every attested vote of the pop-cli and demo runs
(`demo/output/`), with windows strictly inside the day. A bound at or beyond the forecast horizon
(the `end` of the last era summary) cannot be translated: `--invalid-hereafter` at the horizon
slot fails with `TimeTranslationPastHorizon`, one slot earlier succeeds (review of 2026-10-03).

**`env.sh`** exports:

| variable | value |
|---|---|
| `POP_DEVNET_DIR` | this directory (absolute, symlinks resolved) |
| `YACI_CLI_HOME`, `POP_YDK_LINK` | `/tmp/pop-ydk` |
| `CARDANO_NODE_SOCKET_PATH` | `/tmp/pop-ydk/local-clusters/default/node/node.sock` |
| `CARDANO_CLI`, `CARDANO_NODE_BIN` | `$POP_DEVNET_DIR/.home/cardano-node/bin/cardano-cli`, `.../cardano-node` |
| `TESTNET_MAGIC`, `CARDANO_NODE_NETWORK_ID` | `42` |
| `YACI_STORE_URL` | `http://localhost:8080/api/v1` |
| `OGMIOS_URL`, `OGMIOS_WS_URL` | `http://localhost:1337`, `ws://localhost:1337` |
| `KUPO_URL` | `http://localhost:1442` |
| `ADMIN_URL` | `http://localhost:10000` |
| `SUBMIT_API_URL` | `http://localhost:8090/api/submit/tx` |
| `GENESIS_DIR`, `BYRON_GENESIS`, `SHELLEY_GENESIS`, `ALONZO_GENESIS`, `CONWAY_GENESIS` | `/tmp/pop-ydk/local-clusters/default/node/genesis/*.json` (rewritten on every fresh start) |

**`verify/`**: `e2e.sh [--no-reset] [--keep-running]` runs the end-to-end verification (fresh
chain by default, stops at the end, then checks independently of the scripts that no listener,
program or working directory of the devnet is left) and writes `logs/verify-<UTC>/` with
`REPORT.md`, `summary.json`, `transcript.log` and every raw response. `lifecycle.sh` runs the
lifecycle regression tests (client `cardano-cli` runs while stopped and during a start, the new
session, Ctrl-C during a start, two concurrent starts, argument checks, tip recording on the
genesis-only tip the review captured; about 2 minutes, three starts; the devnet must be stopped)
and writes `logs/lifecycle-<UTC>/`.
`python3 verify/test_procs.py` unit-tests `procs.py` without a devnet. `install_download_test.sh` exercises the
download path of `install.sh` into a throwaway home (Ogmios and Kupo only, ~100 MB). Helpers:
`cip179_cbor.py` (stdlib CBOR encoder/decoder and CIP-179 v5 definition/response payloads with
integer keys, including SPEC key 9), `chain_txs.py` (N chained transactions submitted
back-to-back), `ogmios_block.mjs <height>` (one block via Ogmios chain-sync, transactions in
block order).

## Demo parameters

Set in `config/devnet.properties` (imported after the npm package's own config, so it overrides
it) and `config/fresh.cmds`. Mainnet values: Koios `/epoch_params` for epoch 659 (2026-10-02).

| parameter | devnet | beta5 default | mainnet | why |
|---|---|---|---|---|
| epoch length | 300 slots = 5 min | 600 | 432000 | Info-action lifecycle in minutes (`create-node --epoch-length 300`) |
| slot length / block time / f | 1 s / 1 s / 1.0 | same | 1 s / ~20 s / 0.05 | DevKit defaults: one block per slot |
| `securityParam` k | 1200 | derived: 50 for 300-slot epochs | 2160 | stability window 3k/f = 3600 slots = 1 h, so a stopped chain can be resumed within an hour |
| `govActionLifetime` | 6 epochs = 30 min | 6 | 6 | mainnet semantics; a proposal made in epoch e has `expiresAfter` = e + 6 (verified) |
| `govActionDeposit` | 100 ADA | 1,000 ADA | 100,000 ADA | affordable for test wallets |
| `dRepDeposit` | 2 ADA | 500 ADA | 500 ADA | affordable for test wallets |
| `dRepActivity` | 100 epochs (~8.3 h) | 20 | 20 | demo DReps never go inactive |
| max tx execution units | 16.5M mem / 10B steps | same | same | judge Groth16 cost against the real budget |
| max block execution units | 72M mem / 20B steps | same | same | |
| `maxTxSize` | 16384 B | same | same | |
| protocol version | 11.0 | same | 11.0 | |
| Ogmios / Kupo | 7.0.0 / 2.12.0 | 6.14.0.2 / 2.11.0.1 (Linux-only builds) | | the same versions on both platforms (aarch64-macos and x86_64-linux builds), for node 11.0.1 |

Consequences:
- **CIP-179 `end_epoch`** for a survey linked to an Info action proposed in epoch e is
  e + 6 (SPEC §7): the node reports `proposedIn` e and `expiresAfter` e + 6 (verified). The ledger
  accepts votes while the current epoch is <= `expiresAfter` (cardano-ledger Conway `Gov.hs`,
  `checkVotesAreNotForExpiredActions`), i.e. until the end of epoch e + 6, 30 to 35 minutes after
  submission. The deposit of an expired action was returned at the start of epoch
  `expiresAfter` + 2 (proposed in epoch 3, `expiresAfter` 9, refunded at the start of epoch 11;
  `demo/output/pop-cli-verify-20261003T020242Z/transcript-part2.log`).
  Read `expiresAfter` from `cardano-cli conway query gov-state`; Yaci Store's proposal records carry
  `epoch` and `status` but no expiry. (`cardano-cli conway query proposals` omits proposals of the
  current epoch: research note, not re-checked.)
- Because 3k/f (3600) exceeds the epoch length, yaci-cli prints a warning and the ledger never
  computes staking rewards: the reward calculation (RUPD) starts only `ceil(4k/f)` = 4800 slots
  into an epoch (cardano-ledger `Shelley/Rules/Rupd.hs`). Transactions, Plutus scripts and
  governance are unaffected.
- The Yano bootstrap shifts the genesis 3 epochs into the past, so a fresh chain starts at
  epoch 3, slot ~930, and `systemStart` is about 15 minutes before the start.

## Using the devnet from other components

**Funding.** `./topup.sh <addr> <ada>`, or one of the 20 pre-funded addresses (10,000 ADA each,
listed in `logs/yaci-cli.log` with their extended signing keys; mnemonic
`test test ... test sauce`, path `m/1852'/1815'/i'/0/0`).

**Building and submitting.** `cardano-cli conway transaction build` evaluates scripts in-process
(cardano-api's ledger evaluator) with the protocol parameters, UTxO and era history it queries from
the node; the node evaluates them again on submission. Submit with `cardano-cli conway transaction submit`, or `POST $SUBMIT_API_URL` with
`Content-Type: application/cbor` and the raw tx bytes (HTTP 202 and the tx id as a JSON string),
or `POST $YACI_STORE_URL/tx/submit` (research: curl 8.7.1 then exits with code 56 although the tx
is accepted; Python and Node clients are fine). Script cost evaluation over HTTP:
`POST $YACI_STORE_URL/utils/txs/evaluate` (evaluator mode `ogmios` on this stack, as the start log
shows) or Ogmios `evaluateTransaction`; with Ogmios running, BLS12-381 scripts evaluate correctly
(research measurement; the DevKit's default scalus evaluator fails on BLS builtins).

**CIP-179 metadata with integer keys.** `--metadata-cbor-file <file>` with the CBOR of
`{17: payload}` keeps integer map keys (verified). Read it back byte-exact from Yaci Store:

- `GET /txs/{hash}/metadata/cbor` -> `[{"label": "17", "metadata": "<hex>", "slot", "block_number", "block_time"}]`;
  for our single-label transactions `metadata` is byte-identical to the submitted `{17: payload}` CBOR;
- `GET /txs/metadata/labels/17?count=100` -> `[{"tx_hash", "slot", "block_number", "block_time", "cbor_metadata", "json_metadata"}]`.

Do **not** use the JSON renderings for CIP-179 payloads: Yaci Store's `json_metadata` turns integer
keys into strings; Ogmios (started by yaci-cli without `--include-metadata-cbor`) emits a
best-effort `json` that drops every map entry holding a byte string (keys 1, 3, 9 of our
payloads); Kupo's `/metadata/{slot}` `raw` is re-encoded from that lossy JSON (its `hash` still
equals the transaction's auxiliary-data hash).

**Order, validity and signers (what the tally needs, SPEC §8).**

| need | source that works | does not work |
|---|---|---|
| slot, block height | Yaci Store `/txs/{hash}`: `slot`, `block_height` | |
| tx index in block | position in `GET /blocks/{number or hash}/txs` (block order, verified with 5 dependent txs); Kupo match field `transaction_index`; Ogmios chain-sync | `/txs/{hash}` has no index field; label listing order within a slot is arbitrary |
| is_valid | Ogmios chain-sync: `spends == "collaterals"` marks a phase-2-invalid tx | Yaci Store `invalid` is always `false` (the API never sets it); `/blocks/{n}/txs` answers HTTP 500 for a block that contains an invalid tx |
| required signers | Ogmios `requiredExtraSignatories`; decoding the tx body (field 14, CBOR tag-258 set) | Yaci Store `required_signers` is `null` even when field 14 is present |
| CIP-179 payload bytes | Yaci Store metadata CBOR endpoints | Ogmios/Kupo metadata (lossy) |
| redeemers, withdrawals | Yaci Store `/txs/{hash}/redeemers`, `/txs/{hash}/withdrawals`, `/accounts/{stake}/withdrawals`, `/scripts/datum/{hash}/cbor` (research) | |

Observed for a phase-2-invalid transaction: Yaci Store returns no metadata, redeemers or
withdrawals for it and leaves it out of the label-17 listing, but still lists it at
`/txs/{hash}` (`invalid: false`, `fees` = collateral, one output with null address and amount).
Paging `GET /txs/metadata/labels/17` with small pages (`count=2`) returned duplicates and missed
transactions that share a slot; `page` is 1-based (`page=0` behaves as page 1). A tally should
take order, validity and signers from a chain-sync source (Ogmios, or a node-socket client) and
the payload bytes from Yaci Store, or enumerate blocks.

**Governance.** Every fresh chain already contains, from the Yano bootstrap, a stake/DRep
registration with vote delegation (block 1, tx `dbe37f39...`), a ParameterChange proposal for the
PlutusV3 cost model (block 2, `cc2232b4...`) and the DRep's YES vote (block 3, `a289b1fa...`);
the ids are the same on every fresh chain. Register the deposit-return stake address before
submitting a proposal (the ledger has a `ProposalReturnAccountDoesNotExist` failure in Conway
`Gov.hs`; the verification registers it first, the failure itself was not tested). cardano-cli 11
downloads anchors during `transaction build` (DRep registrations: research; proposals: observed by
`pop gov info-action`, which fails unless the anchor hashes to the anchor hash, and `file://` URLs
are refused with "Unsupported URL scheme"), so serve anchors locally (`python3 -m http.server`, or
`pop gov serve-anchors`).

**Time.** Use `slot.py` (or the same affine formula) to build validity intervals for
`pop_attest` (SPEC §6.2 rule 4): `./slot.py validity` prints a window inside today's UTC day.

## Ports and endpoints

| port | service | endpoints |
|---|---|---|
| 3001 | cardano-node N2N | node socket: `$CARDANO_NODE_SOCKET_PATH` |
| 8090 | cardano-submit-api | `POST /api/submit/tx` |
| 1337 | Ogmios | `GET /health`, JSON-RPC `POST /`, WebSocket `ws://localhost:1337` |
| 1442 | Kupo | `/health`, `/matches/{pattern}`, `/metadata/{slot}`, `/checkpoints` |
| 8080 | Yaci Store | `/api/v1/...` (list in `reference/`), OpenAPI `/v3/api-docs`, Swagger UI `/swagger-ui.html` (per the start log) |
| 10000 | yaci-cli admin | `/local-cluster/api/admin/devnet` (info), `/devnet/status`, `POST /devnet/reset`, `POST /local-cluster/api/addresses/topup`, `/local-cluster/api/addresses/{addr}/utxos`, Swagger `/swagger-ui.html`, MCP `/mcp` (research) |
| 12788, 12798 | node metrics | localhost only |

All services except the node metrics listen on **all interfaces** (`*:port`, hard-coded in
yaci-cli's templates): keep a firewall on in untrusted networks (the macOS application firewall; on
a Linux machine, for example `ufw`, and in particular on a remote server, whose devnet ports would
otherwise be reachable from the network). Yano listens on 6060 and 14447 during bootstrap only.

## Pitfalls

### PID-file hazard
Every yaci-cli start force-kills the PIDs listed in `.home/pids/*.pid` (and their descendants).
Never run a second yaci-cli (or `npx yaci-devkit ...`) against this home while the devnet runs: it
kills the running node. After a crash those PIDs may belong to unrelated processes, so the scripts
delete the pid files (and `.home/run/devnet.pgid`) whenever nothing runs (`stop.sh`, `start.sh`,
`install.sh`). The npm wrapper `start.mjs` additionally records and kills a PID in
`~/.yaci-cli/yaci-cli.pid`; the scripts bypass it and run the yaci-cli binary with the same
arguments.

### Concurrent lifecycle commands
`start.sh`, `stop.sh`, `reset.sh`, `install.sh` and `verify/install_download_test.sh` hold an
exclusive `flock(2)` on `.home/run/lifecycle.lock` while they run (file descriptor 9; the kernel
releases it when the script exits or is killed, so it cannot go stale; yaci-cli and its children
never inherit it). A second command waits, printing the holder (`pid N (start.sh) since T`) every
15 s, for up to `POP_LOCK_WAIT` seconds (default 600; `POP_LOCK_WAIT=0` fails at once). Without it,
two `start.sh` started in the same instant both passed the "already running" check and both
deleted the cluster folder (review finding). `reset.sh` passes its lock on to the `stop.sh` it runs
and the `start.sh` it execs. The lock serialises lifecycle changes only: anyone may still stop the
devnet another agent is using, once that agent's command has finished.

### Ctrl-C and closing the terminal
The devnet runs in its own session, so neither reaches it. Before this was fixed, a Ctrl-C during
`start.sh` reached every devnet process (they shared the terminal's process group): Ogmios, Kupo and
submit-api died, the node stopped serving its socket and the stack never became healthy again
(review finding; SIGINT sent to `start.sh`'s process group, as the terminal does for Ctrl-C). `install.sh`'s download, by contrast, stays in the terminal's process group and
is terminated with it.

### Stability window
A stopped chain resumes only if the gap between its last block and the wall clock is below
3k/f = 3600 slots (1 hour): beyond that the node cannot forecast the ledger view and the chain
stays frozen at its old tip (research: a 388-slot gap froze a k = 100 chain). `start.sh --resume`
checks this from `.home/run/last-stop.json`; `status.sh` shows the time left. Verified here: resume
after a 232 s stop (scripts before the review fixes), and with the final scripts after an 8 s stop
and with an empty `last-stop.json` (warning, then resumed: block 950 -> 968); see VERIFIED.md.
Not tested: resume after a laptop sleep.

### Socket path limit
macOS limits unix-socket paths to 104 bytes (`sun_path`; Linux to 108). The node socket lives inside
the yaci home, so yaci-cli gets the short link `/tmp/pop-ydk` as `YACI_CLI_HOME` (socket path 50
bytes). A checkout at a long path would otherwise fail with `File name too long: .../node.sock`.

### Environment leaking into yaci-cli
yaci-cli is a Spring Boot application: environment variables become properties (relaxed binding),
so the client variables of `env.sh` (`OGMIOS_URL`, `KUPO_URL`, `YACI_STORE_URL`) would become
yaci-cli's download-URL overrides (observed: "Downloading ogmios from http://localhost:1337").
The scripts start yaci-cli with `env -i` and an explicit minimal environment.

### yaci-cli does not exit after a command
`yaci-cli download ...` prints its result (`true`) and keeps running with its admin server on port
10000; `install.sh` waits for the result line and terminates it. The printed result is `true` even
when a download failed, so the files are checked afterwards.

### Other notes
- Logs: yaci-cli `logs/yaci-cli.log`; node `.home/local-clusters/default/node/node.log`; Yaci
  Store `.home/components/store/logs/yaci-store.log`; Yano `.home/components/yano/yano.log`.
- On macOS cardano-node runs under Rosetta; macOS may under-report the RSS of translated processes.
  Observed RSS: node ~100 MB, Yaci Store ~180-350 MB, Ogmios ~75 MB, Kupo ~75 MB.
- Yaci Store cannot serve tx or block CBOR (`/txs/{hash}/cbor`, `/blocks/{hash}/cbor` answer 404
  "Make sure store.*.save-cbor=true is enabled"); yaci-cli rewrites the store configuration on
  every start and offers no pass-through, and the research found environment overrides
  ineffective in the native image.
- Startup sequence of a fresh chain (`logs/yaci-cli.log`): Yano bootstraps and shifts genesis
  back 3 epochs, registers a DRep and votes in the PV11 cost model, the node syncs from Yano and
  restarts as block producer, then submit-api, Ogmios, Kupo and Yaci Store start. Launch to ready:
  37, 36, 34, 33 and 33 s for five fresh starts (1-minute load averages 2.4 to 21 on 10 cores,
  other jobs running); resume 18 s; in-place reset 32 s. With the final scripts: 38, 35, 32 and
  35 s for four fresh starts (load 6 to 13), 18 s for two resumes, 30 s for an in-place reset.
  The SPEC v1.2 demo runs of 2026-10-03 started fresh chains in 34 and 33 s
  (`demo/output/run-20261003T072736Z`, `run-20261003T073841Z`; 1-minute load 3.8 and 3.0) and in
  33 and 38 s (`run-20261003T091424Z`, `run-20261003T091956Z`; load 6.5 and 7.2), and in 48 s
  (`run-20261003T101918Z`; load 14.1).

## Provenance

The install was moved here from the research scratchpad (2026-10-02): `beta5/node_modules`,
`package*.json` -> `devnet/`, `yaci-home-beta5` -> `devnet/.home`; the old cluster state and logs
were deleted, and the npm package's config files were restored to their pristine versions (the
overrides now live in `config/devnet.properties`). Changes from the research setup: yaci-cli is
started directly instead of through `start.mjs`, with a clean environment; `govActionLifetime` 6
instead of 10; explicit execution limits; download step that terminates yaci-cli. The research
notes are summarized in the session's `research/devnet.txt`; facts taken from it without
re-checking are marked "research" above.

An independent review of the scripts (2026-10-02) found that a client `cardano-cli` counted as a
devnet process, that `stop.sh` aborted on a genesis-only tip, that Ctrl-C during `start.sh` broke
the devnet, and that concurrent lifecycle commands could race; plus input-validation gaps. All
were fixed (new session and process-group record, `procs.py`, best-effort tip recording, the
lifecycle lock, argument checks) and are covered by `verify/lifecycle.sh`; VERIFIED.md has the
details and evidence.
