# Devnet verification (2026-10-02 and 2026-10-03)

Everything below was run in this repository on 2026-10-02 and 2026-10-03 (UTC) on the machine
described in the appendix (macOS 27.0 arm64, 10 cores, other jobs running: 1-minute load averages
2 to 21). The scripts were revised after an independent review (see
[Review findings and fixes](#review-findings-and-fixes-2026-10-03)). The two authoritative runs
both use the final scripts:

- **`logs/verify-20261003T000038Z`**: `verify/e2e.sh` reset the devnet to a fresh chain, ran every
  check and stopped it again in 60 s, with **28 PASS, 0 FAIL, 15 OBSERVED**.
- **`logs/lifecycle-20261003T000145Z`**: `verify/lifecycle.sh`, the regression tests for the review
  findings (three starts), in 112 s, with **13 PASS, 0 FAIL**.

Both generated reports are appended verbatim at the end (exact commands, HTTP calls and raw
responses). Reproduce with:

```sh
verify/e2e.sh                       # fresh chain, all checks, stop; output in logs/verify-<UTC>/
verify/lifecycle.sh                 # lifecycle regression tests (devnet must be stopped); logs/lifecycle-<UTC>/
python3 verify/test_procs.py -v     # unit tests of procs.py (process identification), no devnet
verify/install_download_test.sh     # download path of install.sh (Ogmios + Kupo, throwaway home)
```

Legend: **PASS/FAIL** = a property the demo relies on; **OBSERVED** = documented behaviour that
tooling must take into account (not a failure of the devnet).

## Task checklist

| task item | result | evidence (check id in the appendix) |
|---|---|---|
| start a fresh devnet and wait until ready | PASS: ready after 38 s (`./reset.sh` -> `start.sh`), whole stack healthy | `start`, raw "Startup output" and "./status.sh while running" |
| `cardano-cli query tip` | PASS: Conway, epoch 3, slot 934, `syncProgress` 100.00 | `tip` |
| demo parameters in effect | PASS: epochLength 300, securityParam 1200, govActionLifetime 6, govActionDeposit 100 ADA, dRepDeposit 2 ADA, dRepActivity 100, PV 11.0, maxTx 16.5M mem / 10B steps, maxBlock 72M / 20B, maxTxSize 16384 | `params.genesis`, `params.protocol` |
| Info-action lifetime | PASS: `proposedIn` 3, `expiresAfter` 9 = 3 + 6, deposit 100,000,000 lovelace | `info.lifetime` |
| top up a new address | PASS: `./topup.sh <addr> 1000` exit 0, node balance 1,000,000,000 lovelace | `topup` |
| label-17 tx via `--metadata-cbor-file`, CIP-179 map with integer keys | PASS: survey definition (keys 0-7 and 9) and Keyholder response (keys 0-4) built with `cardano-cli conway transaction build --metadata-cbor-file`; read back byte-identical, all map keys integers | `definition.yaci.metadata_cbor`, `response.yaci.metadata_cbor`, `*.yaci.label17` |
| read back `/api/v1/txs/{hash}`: `required_signers`, `invalid`, `slot`, `block_height` | PASS for presence and `slot`/`block_height`/`invalid: false` on valid txs. OBSERVED: `required_signers` is `null` although the body has field 14; `invalid` stays `false` for a phase-2-invalid tx | `*.yaci.fields`, `*.yaci.required_signers`, `invalid.yaci.flag` |
| `/api/v1/txs/{hash}/metadata/cbor` | PASS: `[{"label": "17", "metadata": "<hex>", ...}]`, `metadata` = submitted `{17: payload}` CBOR byte for byte | `definition.yaci.metadata_cbor` |
| tx with `--required-signer-hash` shows required signers | body: PASS (field 14 = tag-258 set with the key hash). Ogmios: PASS (`requiredExtraSignatories`). Yaci Store: OBSERVED `null` | `*.body`, `*.ogmios.signers`, `*.yaci.required_signers` |
| how to get the tx index within its block | PASS: position in `GET /api/v1/blocks/{number or hash}/txs` = Ogmios block order = forced spend order of 5 chained txs in one block (differs from hash order); Kupo `transaction_index` agrees. `/txs/{hash}` has no index field | `order.listing`, `order.txindex` |
| endpoint listing a block's transactions in order | `GET /api/v1/blocks/{number or hash}/txs` (both forms identical). OBSERVED: HTTP 500 for a block containing a phase-2-invalid tx | `order.listing`, `invalid.yaci.metadata` |
| stop | PASS: `./stop.sh` exit 0, `./status.sh` exit 1, no pid files left, and a scan independent of the scripts finds no listener on the 10 devnet ports, no program running from the yaci home, no process with its working directory inside it and no `devnet.pgid` | `stop` |
| lifecycle robustness (review findings) | PASS: 13 of 13 regression checks | appendix "Lifecycle regression tests" |

## Findings that matter for other components

1. **Yaci Store `invalid` is always `false`.** A real phase-2-invalid transaction (always-fail
   Plutus V3 script, `is_valid` flipped to false, accepted by the node with HTTP 202, collateral
   consumed, script UTxO untouched, Ogmios `spends: "collaterals"`) is reported by
   `/txs/{hash}` with `"invalid": false`, `fees` = 5,000,000 (the collateral) and one output with
   null address and amount. Source reading agrees: the v2.0.1 and master `TransactionService` build
   the response without setting `invalid` (the DTO's primitive `boolean invalid` defaults to false).
   Yaci Store does omit that tx's metadata (`/metadata/cbor` -> `[]`), its redeemers (`[]`) and
   its entry in the label-17 listing. (`invalid.*`)
2. **Yaci Store `required_signers` is `null`** for every transaction checked (2 in each full run,
   6 more in exploratory runs), although the body carries field 14 and Ogmios reports the signer.
   The v2.0.1 API maps the stored value, so it is already missing in storage; root cause not
   established. Use Ogmios `requiredExtraSignatories` or decode the body. (`*.yaci.required_signers`)
3. **Metadata JSON is lossy everywhere except Yaci Store's CBOR endpoints.** Yaci Store
   `json_metadata` turns integer keys into strings. Ogmios (as started by yaci-cli, without
   `--include-metadata-cbor`) returns only a `json` rendering that **drops every entry holding a
   byte string**: keys 1 and 9 of the definition, 1 and 3 of the response. Kupo's
   `/metadata/{slot}` `raw` re-encodes that lossy JSON (text keys, entries missing), while its
   `hash` equals the transaction's auxiliary-data hash. (`*.ogmios.metadata`, `*.kupo.metadata`)
4. **Label-17 paging is unstable within a slot.** `count=100` returned all 7 label-17 txs; walking
   `count=2` pages 1..4 returned 7 entries with a duplicate (`ded9c261`) and a miss (`73e35cfa`)
   (the four earlier full runs: the same pattern, one or two duplicates and as many misses).
   Pages are 1-based; `page=0` behaves as page 1. (`paging`)
5. **Slot/time conversion is affine and exact.** Ogmios `eraSummaries`: 7 eras, all starting at
   slot 0 and time 0 with 1000 ms slots, last era epochLength 300 and safeZone 3600 (= 3k/f).
   `cardano-cli query slot-number` equals `slot.py to-slot` (935 = 935); `slot.py now` equals the
   tip slot; the admin API `startTime` equals the genesis `systemStart`. (`slots.*`)
6. Every fresh chain contains the Yano bootstrap transactions (stake/DRep registration, PlutusV3
   cost-model proposal, DRep YES vote at block heights 1, 2, 3) with the same tx ids each time
   (`dbe37f39...`, `cc2232b4...`, `a289b1fa...`): start logs of 2026-10-02 22:13 (including its
   in-place reset) and 22:51 UTC, and all five fresh-start logs of 2026-10-03 00:00-00:05 UTC
   (`logs/yaci-cli-20261003T0004*.log` shows them twice: fresh start, then in-place reset).

## Review findings and fixes (2026-10-03)

An independent reviewer found three medium and five low findings in the scripts. All are fixed;
every fix was re-verified with the final scripts. "Before" evidence is the reviewer's, except
where marked as reproduced here.

| # | finding | fix | evidence after the fix |
|---|---|---|---|
| 1 | medium: every process executing a binary under the yaci home counted as a devnet process, including client `$CARDANO_CLI` runs: a stopped devnet looked RUNNING, `start.sh` refused (even with an empty pid list, from two separate scans), `stop.sh` killed the client | `procs.py` (new): devnet = the recorded process group of the session `start.sh` creates, plus this checkout's yaci-cli and component programs (`cardano-node run`, submit-api, Ogmios, Kupo, Yaci Store, Yano; no `--version`/`--help`) whose working directory is inside the yaci home, plus descendants; `start.sh` uses one snapshot for test and message | lifecycle `client.stopped`, `client.stopped.poll` (40 of 40 `status.sh --quiet` = 1 while a client polls), `client.poll_start` (start succeeds while a client polls every 0.1 s), `session`; `verify/test_procs.py` (15 tests) |
| 2 | medium: `stop.sh` aborted (KeyError under `set -e`) before killing anything when the node answered `query tip` without slot/block/hash (node at genesis), and left `last-stop.json` truncated to 0 bytes, which then broke `start.sh --resume` and `status.sh` | `lib.sh record_tip`: best effort, never fails, writes `last-stop.json` via a temporary file and rename (complete or absent); `lib.sh stability_window`: a missing, empty or unparsable record means "cannot check" (status: "not recorded"; resume: warning) | replay below with a real genesis-only node; lifecycle `unit.lib` (record_tip on the reviewer's exact JSON under `set -e`); empty-file status and resume below |
| 3 | medium: yaci-cli stayed in `start.sh`'s process group, so Ctrl-C (SIGINT to the foreground group) during the startup wait killed Ogmios, Kupo and submit-api and left the stack broken | yaci-cli starts in a new session (`lib.sh yaci_cli_exec --new-session`: Python `os.setsid()`, then exec), its process group is recorded in `.home/run/devnet.pgid`; `start.sh` traps INT/TERM, explains that the devnet keeps starting, exits 130/143; `stop.sh` also signals the recorded group | lifecycle `sigint` (exit 130 at once, devnet healthy 7 s later, different process groups) and `session`; hangup test below |
| 4 | low: no mutual exclusion between lifecycle commands; two simultaneous `start.sh` both passed the guard and both deleted the cluster folder (the second died only on a log-name collision) | `lib.sh lifecycle_lock`: exclusive `flock(2)` on `.home/run/lifecycle.lock` via fd 9, taken by `start.sh`, `stop.sh`, `reset.sh`, `install.sh`, `install_download_test.sh`; re-entrant for `reset.sh`'s children; yaci-cli never inherits it; log name made unique and `logs/yaci-cli.log` replaced atomically | lifecycle `lock.concurrent`; lock tests below |
| 5 | low: `topup.sh <addr> 007` (or `00`) passed the digit check, the admin API answered HTTP 500 | digits only, at most 11 significant digits (no 64-bit overflow in `ada * 10^6`), leading zeros dropped, 0 rejected | lifecycle `args.topup` (`00` refused as input error), `topup.leading0` (`007` funds 7,000,000 lovelace) |
| 6 | low: `--timeout` not validated; `start.sh --timeout abc` launched yaci-cli and then reported a failed start | `start.sh` and `reset.sh` check `--timeout` (positive integer) before acting; `reset.sh` rejects unknown arguments before stopping anything | lifecycle `args.start` (nothing launched), `args.reset` (running devnet untouched, same `systemStart`) |
| 7 | low: the e2e `stop` PASS relied on `status.sh`, i.e. on the same process heuristic `stop.sh` uses | `e2e.py leftovers()`: independent scan of listeners on the 10 devnet ports, programs executing from the yaci home (except client `cardano-cli`), processes with a working directory inside it, and the `devnet.pgid` record | e2e `stop` (all empty), lifecycle `stop` |
| 8 | low: `install.sh`/README required an unused `pgrep`; README cited the pre-fix 202 s resume | `pgrep` dropped; README cites the 232 s resume of the previous round and this round's resumes | README |

Found while fixing (not in the review): the first version of `procs.py` also counted a separate
`cardano-node run` started from the bundle in another directory (the genesis node of the replay
below). The working-directory condition of rule (b) excludes it: a live scan listed exactly the 11
devnet processes and not that node (pid 58589, cwd in the scratchpad), and
`test_separate_node_from_the_bundle_is_not_the_devnet` covers it. `install.sh`'s download helper
now also kills its background yaci-cli on INT/TERM (not exercised: no install was interrupted).

**Finding 1, reproduced here with the scripts before the fix** (devnet stopped, 23:38Z; command:
`( sleep 25 | "$CARDANO_CLI" conway transaction txid --tx-file /dev/stdin >/dev/null 2>&1 & ); sleep 1;
ps -axww -o pid,pgid,command | grep -F "$CARDANO_CLI" | grep -v grep; ./status.sh --quiet; echo
"status --quiet exit $? (expected 1 = stopped)"; ./status.sh | head -5`):

```
40618 40448 /Users/etairi/dev/research/cardano/devnet/.home/cardano-node/bin/cardano-cli conway transaction txid --tx-file /dev/stdin
status --quiet exit 2 (expected 1 = stopped)
devnet: RUNNING
  PID  PPID    RSS ELAPSED COMMAND
40618     1  39024   00:01 /Users/etairi/dev/research/cardano/devnet/.home/cardano-node/bin/cardano-cli conway transaction txid --tx-file /dev/stdin
```

With the fixed scripts, a `stop.sh` of a running devnet while such a client ran (23:54Z; the last
line is an `echo` of the client's pid found with `ps` afterwards):

```
[23:54:12Z] tip at stop: {"stoppedAtPosixMs": 1790985252175, "slot": 940, "block": 939, "epoch": 3, "hash": "677b0b5c118f110c9a96bd2d4761caff336e1e14990cd9a86bac31385ed4ee09"}
[23:54:12Z] kill -TERM 51163 51368 51369 51370 51401 51402 51465 51466 51467 51468 51504 (and process group 51163)
[23:54:13Z] devnet stopped
client still alive: 51933
```

**Process groups before and after.** With the old scripts (23:37Z) all 11 devnet processes were in
process group 39274, the group of the shell that ran `start.sh` (`ps -o pid,ppid,pgid`), which is
why a terminal Ctrl-C reached them. With the final scripts every devnet process is in the group of
yaci-cli itself (`./procs.py table`, 23:53Z: group 51163 = yaci-cli's pid = `devnet.pgid`;
lifecycle `session`: 11 processes, one group 64916, caller's group 63773).

**Finding 2, replayed under the reviewer's conditions** (23:59Z). A separate cardano-node 11.0.1
ran on a copy of the devnet's `configuration.json` (metrics ports removed) and genesis, with an
empty DB and no peers, in the scratchpad; its `query tip` had no slot, block or hash. The fixed
`stop.sh` then ran against the real, healthy devnet with `node_tip` answered by that node
(`cd <scratch> && POP_YDK_LINK=g .../stop.sh`, `g/local-clusters/default/node/node.sock` = the
genesis node's socket; excerpt, `ls` listings omitted):

```
tip via the genesis socket: {"epoch":0,"era":"Conway","slotInEpoch":0,"slotsToEpochEnd":300,"syncProgress":"56.86"}
devnet before: 0
[23:59:44Z] tip not recorded: the node answered without slot/block/hash: {    "epoch": 0,    "era": "Conway",    "slotInEpoch": 0,    "slotsToEpochEnd": 300,    "syncProgress": "56.81"}
[23:59:44Z] kill -TERM 58036 58192 58193 58194 58220 58221 58281 58282 58308 58309 58310 58589 (and process group 58036)
[23:59:45Z] devnet stopped
stop.sh exit 0
devnet: STOPPED
last stop: not recorded (no usable tip record (FileNotFoundError reading /Users/etairi/dev/research/cardano/devnet/.home/run/last-stop.json))
status exit 1
```

Afterwards `.home/pids` and `devnet.pgid` were gone, no `last-stop.json` (not even an empty one)
and no listener on the devnet ports. The kill list includes the genesis node (58589) only because
`POP_YDK_LINK=g` declared its directory to be the devnet home; without that override the scan
excluded it (see above). Before the fix the reviewer saw `KeyError: 'slot'`, `stop.sh` exit 1, the
devnet still running and a 0-byte `last-stop.json`.

**Finding 2, the leftover of the old bug**: an empty `last-stop.json` (00:06Z, final scripts;
excerpt: the stop before and the tip queries are omitted):

```
last-stop.json now        0 bytes (the old bug's leftover)
devnet: STOPPED
last stop: not recorded (no usable tip record (JSONDecodeError reading /Users/etairi/dev/research/cardano/devnet/.home/run/last-stop.json))
status exit 1
[00:06:23Z] warning: no usable tip record (JSONDecodeError reading /Users/etairi/dev/research/cardano/devnet/.home/run/last-stop.json); cannot check the stability window before resuming
[00:06:41Z] devnet ready after 18s (resume)
```

The chain continued: tip before the stop block 950 / slot 961, after the resume block 968 / slot
981. `health_check` on that genesis-only tip now prints `node FAIL {...}` instead of a Python
traceback (it indexed `tip["slot"]`).

**Finding 3, hangup** (00:08Z): `start.sh` was started as its own process group with SIGINT and
SIGHUP at their defaults (as an interactive shell runs a foreground job), and SIGHUP was sent to
that group 15 s later, as a terminal hangup does (output of the Python driver; excerpt):

```
start.sh returncode: -1 (negative = killed by that signal; -1 = SIGHUP)
devnet healthy 15s after the hangup
devnet process group 72380 vs start.sh's group 72327
```

**Finding 4, the lock primitive** (`lib.sh lifecycle_lock` in a scratch harness `lk.sh` that
sources `lib.sh`, 23:50Z; the scratch path is shortened to `...`): (1) A holds the lock for 4 s, B
waits with the default limit, C gives up after `POP_LOCK_WAIT=1`; (2) a holder runs a child script
that takes the lock too, while a probe from outside reads the holder; (3) a holder execs a script
that takes the lock; (4) the probe when the lock is free; (5) a holder that sleeps 3 s is killed
with SIGKILL:

```
=== 1. contention: A holds 4 s; B waits (POP_LOCK_WAIT default); C gives up after 1 s
[23:50:14Z] lk.sh hold 4 got the lock (pid 48655)
[23:50:14Z] waiting for the devnet lifecycle lock, held by pid 48655 (lk.sh) since 23:50:14Z
[23:50:14Z] waiting for the devnet lifecycle lock, held by pid 48655 (lk.sh) since 23:50:14Z
[23:50:15Z] ERROR: another devnet lifecycle command is still running after 1 s: pid 48655 (lk.sh) since 23:50:14Z (lock .../libtest/run/lifecycle.lock; POP_LOCK_WAIT sets the wait)
C exit 1
[23:50:18Z] lk.sh  got the lock (pid 48689)
B exit 0
=== 2. re-entrant child + probe from outside while the holder waits for the child
[23:50:18Z] lk.sh child got the lock (pid 48732)
[23:50:18Z] lk.sh leaf got the lock (pid 48746)
[23:50:18Z] child returned 0
holder probe: pid 48732 (lk.sh) since 23:50:18Z
=== 3. exec keeps the lock
[23:50:20Z] lk.sh exec got the lock (pid 48788)
[23:50:20Z] lk.sh leaf got the lock (pid 48788)
exit 0
=== 4. probe when free: [$(...)]
[]
=== 5. holder SIGKILLed while sleeping (sleep inherits fd 9 -> lock held until sleep ends)
[23:50:20Z] lk.sh hold 3 got the lock (pid 48822)
[23:50:21Z] ERROR: another devnet lifecycle command is still running after 0 s: pid 48822 (lk.sh) since 23:50:20Z (lock .../libtest/run/lifecycle.lock; POP_LOCK_WAIT sets the wait)
immediately after kill -9: exit 1
[23:50:24Z] lk.sh  got the lock (pid 48888)
after the orphaned sleep ended: exit 0
```

So a holder killed with SIGKILL releases the lock as soon as its last child that inherited fd 9
has exited (case 5: the orphaned `sleep 3` kept it until it ended; a separate test showed that a
child started with `9>&-` does not hold it). The scripts' only long-lived child, yaci-cli, closes
fd 9 before it starts. In the end-to-end concurrency test (`lock.concurrent`) the two `start.sh`
wrote (`concurrent.{a,b}.stderr.txt`, progress lines omitted):

```
== concurrent.a.stderr.txt
[00:03:02Z] starting devnet (fresh) with fresh.cmds; log: /Users/etairi/dev/research/cardano/devnet/logs/yaci-cli-20261003T000302Z.log
[00:03:34Z] devnet ready after 32s (fresh)
== concurrent.b.stderr.txt
[00:03:02Z] waiting for the devnet lifecycle lock, held by pid 67104 (start.sh) since 00:03:02Z
[00:03:17Z] waiting for the devnet lifecycle lock, held by pid 67104 (start.sh) since 00:03:02Z
[00:03:32Z] waiting for the devnet lifecycle lock, held by pid 67104 (start.sh) since 00:03:02Z
[00:03:35Z] ERROR: the devnet is already running (pids: 67155 67347 67348 67349 67359 67360 67420 67421 67444 67445 67451); use ./stop.sh or ./reset.sh
```

**Static checks** of the final scripts: `bash -n` on every script; ShellCheck 0.11.0
(`uvx --from shellcheck-py shellcheck -x -s bash`) reports only SC2034 for two variables of
`lib.sh` used by other scripts and SC1091 for the `../env.sh` source in the verify wrappers;
pyflakes reports nothing for `procs.py` and `verify/*.py` (one unused variable in `e2e.py` was
removed). `python3 -W error::ResourceWarning verify/test_procs.py`: 15 tests OK.

## Further checks with the final scripts (outside the two suites)

**In-place reset, stop, resume** (00:05Z; excerpt: health lines and exit-code echoes omitted):

```
[00:05:17Z] devnet ready after 35s (fresh)
[00:05:17Z] POST http://localhost:10000/local-cluster/api/admin/devnet/reset
[00:05:42Z] admin API answered 'done' after 25s
[00:05:47Z] devnet ready after 30s (in-place reset)
systemStart 2026-10-02T23:50:20Z  slotLength 1000 ms  epochLength 300  k 1200  f 1.0  stability window 3600 slots  now: slot 927, epoch 3
[00:05:47Z] tip at stop: {"stoppedAtPosixMs": 1790985947832, "slot": 927, "block": 926, "epoch": 3, "hash": "c8b1f926462e12f81f1aa84adb97170e5353eb6307a6660ffe8dc0f780bfbcd2"}
[00:05:48Z] kill -TERM 68874 69622 69623 69624 69643 69644 69667 69668 69693 69694 69695 (and process group 68874)
[00:05:49Z] devnet stopped
devnet: STOPPED
last stop: {"stoppedAtPosixMs": 1790985947832, "slot": 927, "block": 926, "epoch": 3, "hash": "c8b1f926462e12f81f1aa84adb97170e5353eb6307a6660ffe8dc0f780bfbcd2"}
resume window: last tip slot 927, wall-clock slot 937, gap 10 slots, stability window 3k/f = 3600 slots: 3590 s left to resume (./start.sh --resume)
status exit 1
[00:05:57Z] last tip slot 927, wall-clock slot 937, gap 10 slots, stability window 3k/f = 3600 slots: 3590 s left to resume
[00:06:15Z] devnet ready after 18s (resume)
systemStart 2026-10-02T23:50:20Z  slotLength 1000 ms  epochLength 300  k 1200  f 1.0  stability window 3600 slots  now: slot 955, epoch 3
```

The resumed chain kept the `systemStart` of the in-place reset and continued from slot 927. The
stop killed 11 processes: yaci-cli, 4 `sh` wrappers, cardano-node, `tee`, cardano-submit-api,
Ogmios, Kupo and yaci-store-n2c.

**install.sh, idempotent path** (00:03Z, takes the lifecycle lock):

```
[00:03:45Z] npm: @bloxbean/yaci-devkit 0.12.0-beta5 present
[00:03:45Z] components: all present
yaci-devkit (npm):  0.12.0-beta5
cardano-node:       cardano-node 11.0.1 - darwin-x86_64 - ghc-9.6
cardano-cli:        cardano-cli 11.0.0.0 - darwin-x86_64 - ghc-9.6
ogmios:             v7.0.0 (ef123abd)
kupo:               v2.12.0+491918
yaci-store, yano:   versions pinned in /Users/etairi/dev/research/cardano/devnet/node_modules/@bloxbean/yaci-devkit-macos-arm64/config/download.properties: yaci.store.version=2.0.1-devkit yano.version=0.1.0-pre6
disk:               2.3G .home, 324M node_modules
[00:03:45Z] install complete
```

**install.sh, download path** (`TMPDIR=<scratchpad> verify/install_download_test.sh`, Ogmios + Kupo
into a throwaway home; `logs/install-download-test-20261003T000421Z.log`):

```
[00:04:21Z] downloading ogmios + kupo into <scratchpad>/pop-dltest.i4dd9g (log: .../logs/install-download-test-20261003T000421Z.log)
[00:04:28Z] yaci-cli download -c ogmios kupo finished after 7s (printed result: true)
[00:04:28Z] download step returned 0 after 7s
layout before fix: ./v7.0.0/bin/ogmios
archives left:     ./components/ogmios/ogmios.zip ./components/kupo/kupo.zip
[00:04:28Z] ogmios: flattening v7.0.0/ (beta5 does not flatten the v7 archive)
ogmios --version:  v7.0.0 (ef123abd)   (Mach-O 64-bit executable arm64)
kupo --version:    v2.12.0+491918   (Mach-O 64-bit executable arm64)
size:              548M
[00:04:31Z] download test passed
```

Afterwards no yaci-cli ran and the throwaway home was gone. So the version override in
`config/devnet.properties` reaches the downloader, the Ogmios fix works on the real archive, and
the download helper terminates yaci-cli. Not run: `npm ci` from scratch and the cardano-node, Yaci
Store and Yano downloads (~2.3 GB installed), to avoid re-downloading what was moved here; the npm
lock was checked offline with `npm ls --all` (`pop-devnet@0.1.0 -> @bloxbean/yaci-devkit@0.12.0-beta5
-> linux-x64, macos-arm64 0.12.0-beta5`).

**Start times** with the final scripts: 38, 35, 32 and 35 s for four fresh starts (1-minute load
averages 6 to 13), 18 s for each of two resumes, 30 s for the in-place reset.

**Isolation**: `~/.yaci-cli` does not exist after all runs, and `.userhome` (the `HOME` of the
devnet process tree) is empty.

**Mainnet reference values** (Koios `/api/v1/epoch_params?_epoch_no=659`, queried 2026-10-02):
`protocol_major 11, protocol_minor 0, max_tx_ex_mem 16500000, max_tx_ex_steps 10000000000,
max_block_ex_mem 72000000, max_block_ex_steps 20000000000, max_tx_size 16384,
gov_action_lifetime 6, gov_action_deposit 100000000000, drep_deposit 500000000, drep_activity 20`.

## Earlier checks (2026-10-02, scripts before the review fixes)

These exercised chain behaviour that the review fixes do not touch; the scripts then identified
processes by executable path and had no lock or new session.

**Resume after a 232 s stop** (`logs/yaci-cli-20261002T225612Z.log`):

```
gap since stop: 232 s
last tip slot 936, wall-clock slot 1170, gap 234 slots, stability window 3k/f = 3600 slots
[22:56:12Z] starting devnet (resume) with resume.cmds; log: /Users/etairi/dev/research/cardano/devnet/logs/yaci-cli-20261002T225612Z.log
[22:56:15Z] waiting... (0s) last log line: ✅ Starting node from directory : /tmp/pop-ydk/local-clusters/default/node
[22:56:30Z] devnet ready after 18s (resume)
node    ok   epoch=3 slot=1189 block=952 era=Conway
ogmios  ok   version=v7.0.0 (ef123abd) sync=1.0
kupo    ok   version=v2.12.0+491918 checkpoint=1189
store   ok   height=952 slot=1189 epoch=3
systemStart 2026-10-02T22:36:42Z  slotLength 1000 ms  epochLength 300  k 1200  f 1.0  stability window 3600 slots  now: slot 1189, epoch 3
```

The chain continued from block 934 (tip at stop: slot 936) with the same `systemStart`. An earlier
resume (202 s pause, before `env -i`) also continued: block 950 -> 968, ready after 18 s.

**In-place reset on a chain with data**: nothing of the old chain survived: `kupo old addr
matches: 0`, `store old def tx: 404`, `store labels/17: 0`, `node utxo old addr: 0`; all processes
except yaci-cli were restarted and the log shows the Yaci Store DB, node DB and Yano data deleted.

**topup.sh input checks**: `./topup.sh <addr> 1.5` -> `ERROR: <ada> must be a positive integer,
got '1.5'`; `./topup.sh bogus 5` -> `ERROR: expected a testnet bech32 address (addr_test1...),
got 'bogus'`; both exit 1.

**Verification runs**: `logs/verify-20261002T223234Z` (27 PASS, 0 FAIL, 12 OBSERVED),
`logs/verify-20261002T223516Z` (27 PASS, 0 FAIL, 14 OBSERVED), `logs/verify-20261002T225017Z`
(28 PASS, 0 FAIL, 15 OBSERVED; the previous authoritative run) and the reviewer's
`logs/verify-20261002T232756Z` (28 PASS, 0 FAIL, 15 OBSERVED). Their results agree with the final
run.

## Negative results and bugs found (all fixed, then re-verified)

- **Review findings 1-8**: see [Review findings and fixes](#review-findings-and-fixes-2026-10-03).
- **Environment leaking into yaci-cli.** The first download test failed: `Downloading ogmios from
  http://localhost:1337` / `java.net.ConnectException: Connection refused` / `Error extracting
  ogmios ... ogmios.zip (No such file or directory)`, same for Kupo, and yaci-cli kept running
  (killed by hand after about 11 minutes). Cause: Spring Boot binds the environment variables `OGMIOS_URL` and
  `KUPO_URL` exported by `env.sh` to yaci-cli's `ogmios.url` / `kupo.url` download overrides.
  Fix: yaci-cli runs under `env -i` with an explicit minimal environment; the download helper
  waits for the result line and terminates yaci-cli. Re-verified by the passing download tests
  (2026-10-02 22:49Z and 2026-10-03 00:04Z).
- **`install.sh` deleted live pid files** when run while the devnet was running (exploratory
  run at 22:17). Fixed: pid files are removed only when nothing runs.
- The first `start.sh` printed a Python `SyntaxError` in its summary line (after the devnet was
  ready); replaced by `slot.py summary`.

## Not verified here

- Platforms other than macOS arm64; a from-scratch `npm ci` and full component download.
- Ctrl-C and hangup from a real interactive terminal: emulated by sending SIGINT or SIGHUP to
  `start.sh`'s process group, which is what the terminal driver does.
- Interrupting `install.sh` during a component download (the new INT/TERM handler of the download
  helper); `stop.sh` waiting for a running `start.sh` (the lock was tested start against start and
  in a harness).
- Resume after more than 232 s (the research resumed after 8.5 min with k = 1200), after the
  1-hour window, or after a laptop sleep.
- Plutus withdraw-zero with BLS12-381 and script evaluation through Yaci Store/Ogmios (verified by
  the earlier research session, not repeated).
- When an expired Info action is removed and its deposit refunded; ratification and DRep votes.
- Yaci Store behaviour for transactions with several metadata labels.

## Appendix: generated reports of the authoritative runs

### Devnet verification report: verify-20261003T000038Z

Generated by `verify/e2e.py`; raw files in `logs/verify-20261003T000038Z/`.
Duration 60 s. Result: 28 PASS, 0 FAIL, 15 OBSERVED.

#### Environment

| item | value |
|---|---|
| date | `2026-10-03T00:00:38+00:00` |
| uptime | `17:00  up 3 days, 9 hrs, 1 user, load averages: 9.84 7.57 5.94` |
| machine | `Darwin 27.0.0 arm64` |
| cardano-node | `cardano-node 11.0.1 - darwin-x86_64 - ghc-9.6` |
| cardano-cli | `cardano-cli 11.0.0.0 - darwin-x86_64 - ghc-9.6` |
| ogmios | `v7.0.0 (ef123abd)` |
| kupo | `v2.12.0+491918` |
| yaci-devkit | `tag=0.12.0-beta5` |
| node | `v24.13.0` |
| python | `3.14.8` |
| uptime at end | `17:01  up 3 days,  9:01, 1 user, load averages: 13.05 9.11 6.64` |

#### Results

| status | check | result |
|---|---|---|
| PASS | `start` | ./reset.sh (stop + fresh genesis + start) exit 0 after 38s |
| PASS | `tip` | cardano-cli query tip: era Conway, epoch 3, slot 934, block 931, syncProgress 100.00 |
| PASS | `params.genesis` | shelley-genesis {'epochLength': 300, 'securityParam': 1200, 'slotLength': 1, 'activeSlotsCoeff': 1.0, 'networkMagic': 42}; conway-genesis {'govActionLifetime': 6, 'govActionDeposit': 100000000, 'dRepDeposit': 2000000, 'dRepActivity': 100} |
| PASS | `params.protocol` | cardano-cli query protocol-parameters: {"protocolVersion": {"major": 11, "minor": 0}, "maxTxExecutionUnits": {"memory": 16500000, "steps": 10000000000}, "maxBlockExecutionUnits": {"memory": 72000000, "steps": 20000000000}, "maxTxSize": 16384, "govActionLifetime": 6, "govActionDeposit": 100000000, "dRepDeposit": 2000000, "dRepActivity": 100, "collateralPercentage": 150, "maxCollateralInputs": 3, "utxoCostPerByte": 4310}; PlutusV3 cost model entries 350 |
| PASS | `slots.cli` | 2026-10-03T00:01:19Z: cardano-cli query slot-number = 935, slot.py to-slot = 935 |
| PASS | `slots.eras` | Ogmios eraSummaries: 7 eras, all start at slot 0 / time 0 with 1000 ms slots; last era epochLength 300, safeZone 3600 |
| PASS | `slots.tip` | tip slot 935 vs slot.py now 935; slot.py epoch(tip) 3 vs tip epoch 3 |
| PASS | `slots.admin` | admin API startTime 1790984744 s = systemStart 2026-10-02T23:45:44Z; securityParam 1200, epochLength 300 |
| PASS | `topup` | ./topup.sh addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj 1000 -> exit 0; node balance 1000000000 lovelace |
| PASS | `definition.body` | signed tx body field 14 (required_signers) = ['a2417e8c48f7ac00ce72158ea702d474df25ec5c2ccb49b58f27658e'] |
| PASS | `definition.yaci.fields` | GET /txs/{hash} has hash, block_height, slot, invalid, required_signers: {"hash": "afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021", "block_height": 936, "slot": 939, "invalid": false, "required_signers": null} |
| OBSERVED | `definition.yaci.required_signers` | Yaci Store /txs/{hash} required_signers = None although the body lists ['a2417e8c48f7ac00ce72158ea702d474df25ec5c2ccb49b58f27658e'] |
| PASS | `definition.yaci.metadata_cbor` | GET /txs/{hash}/metadata/cbor: field 'metadata' (339 B) byte-identical to the --metadata-cbor-file input: True; map keys: ["$: keys [17] types ['int']", "$[17][1][0]: keys [0, 1, 2, 3, 4, 5, 6, 7, 9] types ['int']"] |
| OBSERVED | `definition.yaci.metadata_json` | GET /txs/{hash}/metadata: JSON 'json_metadata' with string keys and 0x-prefixed bytes (integer/text key distinction lost): [0, [{"0": 5, "1": [0, "0xa2417e8c48f7ac00ce72158ea702d474df25ec5c2ccb49b58f27658e"], "2": "PoC devnet check: one person, one vote", "3": "Integer-keyed CIP-179... |
| PASS | `definition.yaci.label17` | GET /txs/metadata/labels/17 lists the tx with cbor_metadata identical to the input; fields ['block_number', 'block_time', 'cbor_metadata', 'json_metadata', 'slot', 'tx_hash'] |
| PASS | `definition.ogmios.signers` | Ogmios chain-sync block 936: requiredExtraSignatories ['a2417e8c48f7ac00ce72158ea702d474df25ec5c2ccb49b58f27658e'] |
| OBSERVED | `definition.ogmios.metadata` | Ogmios label 17 carries fields ['json']; json item keys [0, 2, 3, 4, 5, 6, 7] (strings in JSON) vs submitted integer keys [0, 1, 2, 3, 4, 5, 6, 7, 9]: entries holding byte strings are missing: [1, 9] |
| OBSERVED | `definition.kupo.metadata` | Kupo /metadata/{slot}?transaction_id: hash 2caaef0beb3eb53f..., raw decodes to 259({0: {17: [0, [{"0": 5, "2": "PoC devnet check: one person, one vote", "3": "Integer-keyed CIP-179 v5 survey with personhood policy (key 9).", "4": |
| PASS | `response.body` | signed tx body field 14 (required_signers) = ['3a6e5a83f7b203c5f9abacc5a514cea567db4d206c700f2fb25c5057'] |
| PASS | `response.yaci.fields` | GET /txs/{hash} has hash, block_height, slot, invalid, required_signers: {"hash": "b0eca79a6d44a73c6981354be5f8e706488b472eeb804542fa724036e7740f4b", "block_height": 939, "slot": 942, "invalid": false, "required_signers": null} |
| OBSERVED | `response.yaci.required_signers` | Yaci Store /txs/{hash} required_signers = None although the body lists ['3a6e5a83f7b203c5f9abacc5a514cea567db4d206c700f2fb25c5057'] |
| PASS | `response.yaci.metadata_cbor` | GET /txs/{hash}/metadata/cbor: field 'metadata' (86 B) byte-identical to the --metadata-cbor-file input: True; map keys: ["$: keys [17] types ['int']", "$[17][1][0]: keys [0, 1, 2, 3, 4] types ['int']"] |
| OBSERVED | `response.yaci.metadata_json` | GET /txs/{hash}/metadata: JSON 'json_metadata' with string keys and 0x-prefixed bytes (integer/text key distinction lost): [1, [{"0": 5, "1": ["0xafcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021", 0], "2": 4, "3": [0, "0x3a6e5a83f7b203c5f9abacc5a514cea567db4d206c700f... |
| PASS | `response.yaci.label17` | GET /txs/metadata/labels/17 lists the tx with cbor_metadata identical to the input; fields ['block_number', 'block_time', 'cbor_metadata', 'json_metadata', 'slot', 'tx_hash'] |
| PASS | `response.ogmios.signers` | Ogmios chain-sync block 939: requiredExtraSignatories ['3a6e5a83f7b203c5f9abacc5a514cea567db4d206c700f2fb25c5057'] |
| OBSERVED | `response.ogmios.metadata` | Ogmios label 17 carries fields ['json']; json item keys [0, 2, 4] (strings in JSON) vs submitted integer keys [0, 1, 2, 3, 4]: entries holding byte strings are missing: [1, 3] |
| OBSERVED | `response.kupo.metadata` | Kupo /metadata/{slot}?transaction_id: hash 599dacfe33b6b45e..., raw decodes to 259({0: {17: [1, [{"0": 5, "2": 4, "4": [[1, 0, 0]]}]]}}) |
| PASS | `order.submit` | 5 chained txs submitted back-to-back to cardano-submit-api: [(202, 90.3), (202, 7.2), (202, 5.1), (202, 5.1), (202, 6.6)] |
| OBSERVED | `order.blocks` | chained txs landed in blocks [941] ([5] txs) |
| PASS | `order.listing` | GET /blocks/{number}/txs == GET /blocks/{hash}/txs == Ogmios block order == spend-dependency order, and Kupo transaction_index == position in block |
| OBSERVED | `order.txindex` | GET /txs/{hash} has no tx-index field: none |
| OBSERVED | `paging` | labels/17: count=100 returned 7 txs; count=2 pages 1..4 returned 7 entries, duplicates ['ded9c261'], missing ['73e35cfa']; page=0 -> ['ded9c261', 'cfd4426b'] |
| PASS | `invalid.script` | always-fail PlutusV3 script hash ebb18a12777410738fdeaa77ec0fd582685d677b6b34de9a6e3b6d7e |
| PASS | `invalid.reject_true` | failing script with is_valid = true: node rejects it (exit 1, 'ValidationTagMismatch (IsValid True)' in error: True) |
| PASS | `invalid.accept_false` | same tx with is_valid = false via cardano-submit-api: HTTP 202 b'"240d7256c0592b3672cfaa98702a1898be2ab4b2073ca6b9988abf7a284266bf"' |
| PASS | `invalid.ogmios` | Ogmios block 945: spends 'collaterals', metadata labels ['17'] |
| PASS | `invalid.ledger` | collateral 094f82ba#1 consumed: True; script UTxO 094f82ba#0 unspent: True |
| OBSERVED | `invalid.yaci.flag` | Yaci Store /txs/{hash} of the is_valid=false tx: invalid=False, outputs=[{'tx_hash': '240d7256c0592b3672cfaa98702a1898be2ab4b2073ca6b9988abf7a284266bf', 'output_index': 0, 'address': None, 'stake_address': None, 'amount': None, 'data_hash': None, 'inline_datum': None, 'script_ref': None, 'reference_script_hash': None, 'inline_datum_json': None}], fees=5000000 (= collateral), required_signers=None |
| OBSERVED | `invalid.yaci.metadata` | its label-17 metadata: /txs/{hash}/metadata/cbor -> []; in labels/17 listing: False; /txs/{hash}/redeemers -> []; /blocks/945/txs -> HTTP 500 |
| PASS | `info.lifetime` | Info action 56529b5e (submitted in epoch 3): cardano-cli query gov-state proposedIn 3, expiresAfter 9 (= proposedIn + govActionLifetime 6), deposit 100000000 lovelace |
| OBSERVED | `info.yaci` | Yaci Store /governance-state/proposals/{tx}/0 -> HTTP 200: {"tx_hash": "56529b5ed610540c42d3fcdb5dcaeffae1567227a44bea95bf8a028ef2424d12", "index": 0, "slot": 953, "deposit": 100000000, "return_address": "stake_test1uru0ngj409skcmhypjeksxhqpmekzk2mkmca8035vkdq3vcel8gyw", "gov_action": {"type": "INFO_ACTION"}, "anchor_url": "http://127.0.0.1:63080/info.jsonl; /governance/proposals/{tx} -> HTTP 200 |
| OBSERVED | `openapi` | Yaci Store /v3/api-docs: 142 operations saved |
| PASS | `stop` | ./stop.sh exit 0; ./status.sh exit 1 (1 = stopped); pid files left: []; independent scan: listeners on 10 devnet ports [], programs under the yaci home [], cwd inside it [], devnet.pgid present False; client cardano-cli ignored: 0 |

#### Commands and HTTP calls (verbatim from transcript.log, consecutive repeats folded)

```
$ reset.sh
$ status.sh
$ $CARDANO_CLI query tip --testnet-magic 42
$ $CARDANO_CLI conway query protocol-parameters --testnet-magic 42 --out-file work/pp.json
$ $CARDANO_CLI query slot-number --testnet-magic 42 2026-10-03T00:01:19Z
$ python3 slot.py to-slot 1790985679000
$ python3 slot.py info
POST http://localhost:1337 -> 200
$ $CARDANO_CLI query tip --testnet-magic 42
$ python3 slot.py now
$ python3 slot.py epoch 935
GET http://localhost:10000/local-cluster/api/admin/devnet -> 200
$ $CARDANO_CLI conway address build --payment-verification-key-file work/pay.vkey --testnet-magic 42 --out-file work/pay.addr
$ topup.sh addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj 1000
$ $CARDANO_CLI conway query utxo --address addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj --testnet-magic 42 --output-json
$ python3 verify/cip179_cbor.py definition --owner a2417e8c48f7ac00ce72158ea702d474df25ec5c2ccb49b58f27658e --end-epoch 9 --out work/definition.meta.cbor
$ python3 verify/cip179_cbor.py decode --file work/definition.meta.cbor
$ $CARDANO_CLI conway query utxo --address addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj --testnet-magic 42 --output-json
$ $CARDANO_CLI conway transaction build --testnet-magic 42 --tx-in e9eea018191b1be4330713839799291b48bcad6a591b5b4698ad5ac0f0517932#0 --change-address addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj --metadata-cbor-file work/definition.meta.cbor --required-signer-hash a2417e8c48f7ac00ce72158ea702d474df25ec5c2ccb49b58f27658e --out-file work/definition.body
$ $CARDANO_CLI conway transaction sign --tx-body-file work/definition.body --out-file work/definition.signed --signing-key-file work/pay.skey --signing-key-file work/owner.skey
$ $CARDANO_CLI conway transaction txid --tx-file work/definition.signed
$ $CARDANO_CLI conway transaction submit --tx-file work/definition.signed --testnet-magic 42
GET http://localhost:8080/api/v1/txs/afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021 -> 404
GET http://localhost:8080/api/v1/txs/afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021 -> 200
GET http://localhost:8080/api/v1/txs/afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021/metadata/cbor -> 200
GET http://localhost:8080/api/v1/txs/afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021/metadata -> 200
GET http://localhost:8080/api/v1/txs/metadata/labels/17?count=100 -> 200
$ node verify/ogmios_block.mjs 936
GET http://localhost:1442/metadata/939?transaction_id=afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021 -> 200
$ python3 verify/cip179_cbor.py response --survey-tx afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021 --survey-index 0 --kh 3a6e5a83f7b203c5f9abacc5a514cea567db4d206c700f2fb25c5057 --answer 0 --out work/response.meta.cbor
$ $CARDANO_CLI conway query utxo --address addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj --testnet-magic 42 --output-json
$ $CARDANO_CLI conway transaction build --testnet-magic 42 --tx-in afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021#0 --change-address addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj --metadata-cbor-file work/response.meta.cbor --required-signer-hash 3a6e5a83f7b203c5f9abacc5a514cea567db4d206c700f2fb25c5057 --out-file work/response.body
$ $CARDANO_CLI conway transaction sign --tx-body-file work/response.body --out-file work/response.signed --signing-key-file work/pay.skey --signing-key-file work/kh.skey
$ $CARDANO_CLI conway transaction txid --tx-file work/response.signed
$ $CARDANO_CLI conway transaction submit --tx-file work/response.signed --testnet-magic 42
GET http://localhost:8080/api/v1/txs/b0eca79a6d44a73c6981354be5f8e706488b472eeb804542fa724036e7740f4b -> 404
GET http://localhost:8080/api/v1/txs/b0eca79a6d44a73c6981354be5f8e706488b472eeb804542fa724036e7740f4b -> 200
GET http://localhost:8080/api/v1/txs/b0eca79a6d44a73c6981354be5f8e706488b472eeb804542fa724036e7740f4b/metadata/cbor -> 200
GET http://localhost:8080/api/v1/txs/b0eca79a6d44a73c6981354be5f8e706488b472eeb804542fa724036e7740f4b/metadata -> 200
GET http://localhost:8080/api/v1/txs/metadata/labels/17?count=100 -> 200
$ node verify/ogmios_block.mjs 939
GET http://localhost:1442/metadata/942?transaction_id=b0eca79a6d44a73c6981354be5f8e706488b472eeb804542fa724036e7740f4b -> 200
$ $CARDANO_CLI conway query utxo --address addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj --testnet-magic 42 --output-json
$ python3 verify/chain_txs.py --addr addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj --skey work/pay.skey --kh-skey work/kh.skey --kh 3a6e5a83f7b203c5f9abacc5a514cea567db4d206c700f2fb25c5057 --utxo b0eca79a6d44a73c6981354be5f8e706488b472eeb804542fa724036e7740f4b#0 --lovelace 999620114 --survey afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021 --count 5 --dir work/chain
GET http://localhost:8080/api/v1/txs/3982bf6fd70448b244d3ea7e4852cf74fa3c4111fd8ed47f01b64f64599ef7b0 -> 404
GET http://localhost:8080/api/v1/txs/3982bf6fd70448b244d3ea7e4852cf74fa3c4111fd8ed47f01b64f64599ef7b0 -> 200
GET http://localhost:8080/api/v1/txs/73e35cfa3eca4002914561c28754c1829caec2ae2ee668201db2cd1941bfd418 -> 200
GET http://localhost:8080/api/v1/txs/8b605c86ca476d3cf1197dcc1d5c795c8ccf4f1b6cc96e7e3c53375dfcd7b59d -> 200
GET http://localhost:8080/api/v1/txs/cfd4426b342555d63aad40a3badd20dbdf9ee18f65eb06467849bac0a70a7b04 -> 200
GET http://localhost:8080/api/v1/txs/ded9c261df8a5bdcfb932b61498b4972381e3075985ed81ff0f9f80f4bff6a2b -> 200
GET http://localhost:8080/api/v1/blocks/941/txs -> 200
$ node verify/ogmios_block.mjs 941
GET http://localhost:8080/api/v1/blocks/743f758fabd6187d118dd7e9d353469cd88f78d2a9c32e0dcc243455ee966ccb/txs -> 200
GET http://localhost:1442/matches/addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj?created_after=943&created_before=945 -> 200
GET http://localhost:8080/api/v1/txs/3982bf6fd70448b244d3ea7e4852cf74fa3c4111fd8ed47f01b64f64599ef7b0 -> 200
GET http://localhost:8080/api/v1/txs/metadata/labels/17?count=100 -> 200
GET http://localhost:8080/api/v1/txs/metadata/labels/17?count=2&page=1 -> 200
GET http://localhost:8080/api/v1/txs/metadata/labels/17?count=2&page=2 -> 200
GET http://localhost:8080/api/v1/txs/metadata/labels/17?count=2&page=3 -> 200
GET http://localhost:8080/api/v1/txs/metadata/labels/17?count=2&page=4 -> 200
GET http://localhost:8080/api/v1/txs/metadata/labels/17?count=2&page=5 -> 200
GET http://localhost:8080/api/v1/txs/metadata/labels/17?count=2&page=0 -> 200
$ $CARDANO_CLI hash script --script-file work/always-fail.plutus
$ $CARDANO_CLI conway address build --payment-script-file work/always-fail.plutus --testnet-magic 42 --out-file work/fail.addr
$ $CARDANO_CLI conway query utxo --address addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj --testnet-magic 42 --output-json
$ $CARDANO_CLI conway transaction build --testnet-magic 42 --tx-in ded9c261df8a5bdcfb932b61498b4972381e3075985ed81ff0f9f80f4bff6a2b#0 --tx-out addr_test1wr4mrzsjwa6pquu0m6480mq06kpxsht80d4nfh56dcak6lsejdm28+5000000 --tx-out-inline-datum-value 0 --tx-out addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj+5000000 --change-address addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj --out-file work/lock.body
$ $CARDANO_CLI conway transaction sign --tx-body-file work/lock.body --out-file work/lock.signed --signing-key-file work/pay.skey
$ $CARDANO_CLI conway transaction txid --tx-file work/lock.signed
$ $CARDANO_CLI conway transaction submit --tx-file work/lock.signed --testnet-magic 42
GET http://localhost:8080/api/v1/txs/094f82baff0cae17d3865b2e6c6915201b724f4edbb05b95393c0f1d422bd071 -> 404
GET http://localhost:8080/api/v1/txs/094f82baff0cae17d3865b2e6c6915201b724f4edbb05b95393c0f1d422bd071 -> 200
$ python3 verify/cip179_cbor.py response --survey-tx afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021 --survey-index 0 --kh a7ab20fb1cc09f39d69a251048c9b67098ef498072cfecba9e356689 --answer 1 --out work/invalid.meta.cbor
$ $CARDANO_CLI conway transaction build-raw --tx-in 094f82baff0cae17d3865b2e6c6915201b724f4edbb05b95393c0f1d422bd071#0 --tx-in-script-file work/always-fail.plutus --tx-in-inline-datum-present --tx-in-redeemer-value 0 --tx-in-execution-units (500000000, 1000000) --tx-in-collateral 094f82baff0cae17d3865b2e6c6915201b724f4edbb05b95393c0f1d422bd071#1 --tx-out addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj+4000000 --fee 1000000 --protocol-params-file work/pp.json --metadata-cbor-file work/invalid.meta.cbor --required-signer-hash a7ab20fb1cc09f39d69a251048c9b67098ef498072cfecba9e356689 --out-file work/invalid.body
$ $CARDANO_CLI conway transaction sign --tx-body-file work/invalid.body --signing-key-file work/pay.skey --signing-key-file work/kh2.skey --out-file work/invalid.signed
$ $CARDANO_CLI conway transaction txid --tx-file work/invalid.signed
$ $CARDANO_CLI conway transaction submit --tx-file work/invalid.signed --testnet-magic 42
POST http://localhost:8090/api/submit/tx -> 202
GET http://localhost:8080/api/v1/txs/240d7256c0592b3672cfaa98702a1898be2ab4b2073ca6b9988abf7a284266bf -> 404
GET http://localhost:8080/api/v1/txs/240d7256c0592b3672cfaa98702a1898be2ab4b2073ca6b9988abf7a284266bf -> 200
$ node verify/ogmios_block.mjs 945
$ $CARDANO_CLI conway query utxo --address addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj --testnet-magic 42 --output-json
$ $CARDANO_CLI conway query utxo --address addr_test1wr4mrzsjwa6pquu0m6480mq06kpxsht80d4nfh56dcak6lsejdm28 --testnet-magic 42 --output-json
GET http://localhost:8080/api/v1/txs/240d7256c0592b3672cfaa98702a1898be2ab4b2073ca6b9988abf7a284266bf/metadata/cbor -> 200
GET http://localhost:8080/api/v1/txs/metadata/labels/17?count=100 -> 200
GET http://localhost:8080/api/v1/txs/240d7256c0592b3672cfaa98702a1898be2ab4b2073ca6b9988abf7a284266bf/redeemers -> 200
GET http://localhost:8080/api/v1/blocks/945/txs -> 500
$ $CARDANO_CLI conway query utxo --address addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj --testnet-magic 42 --output-json
$ $CARDANO_CLI conway transaction build --testnet-magic 42 --tx-in 094f82baff0cae17d3865b2e6c6915201b724f4edbb05b95393c0f1d422bd071#2 --change-address addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj --certificate-file work/stake.cert --witness-override 2 --out-file work/stakereg.body
$ $CARDANO_CLI conway transaction sign --tx-body-file work/stakereg.body --out-file work/stakereg.signed --signing-key-file work/pay.skey --signing-key-file work/stake.skey
$ $CARDANO_CLI conway transaction txid --tx-file work/stakereg.signed
$ $CARDANO_CLI conway transaction submit --tx-file work/stakereg.signed --testnet-magic 42
GET http://localhost:8080/api/v1/txs/830838f4bddc28e333e0659dcc097d72f9c6aae3c80e12b35ce251cdc02eaf9d -> 404
GET http://localhost:8080/api/v1/txs/830838f4bddc28e333e0659dcc097d72f9c6aae3c80e12b35ce251cdc02eaf9d -> 200
$ $CARDANO_CLI conway query utxo --address addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj --testnet-magic 42 --output-json
$ $CARDANO_CLI query tip --testnet-magic 42
$ $CARDANO_CLI conway transaction build --testnet-magic 42 --tx-in 830838f4bddc28e333e0659dcc097d72f9c6aae3c80e12b35ce251cdc02eaf9d#0 --change-address addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj --proposal-file work/info.action --out-file work/info.body
$ $CARDANO_CLI conway transaction sign --tx-body-file work/info.body --out-file work/info.signed --signing-key-file work/pay.skey
$ $CARDANO_CLI conway transaction txid --tx-file work/info.signed
$ $CARDANO_CLI conway transaction submit --tx-file work/info.signed --testnet-magic 42
GET http://localhost:8080/api/v1/txs/56529b5ed610540c42d3fcdb5dcaeffae1567227a44bea95bf8a028ef2424d12 -> 200
GET http://localhost:8080/api/v1/governance-state/proposals/56529b5ed610540c42d3fcdb5dcaeffae1567227a44bea95bf8a028ef2424d12/0 -> 200
GET http://localhost:8080/api/v1/governance/proposals/56529b5ed610540c42d3fcdb5dcaeffae1567227a44bea95bf8a028ef2424d12 -> 200
GET http://localhost:8080/v3/api-docs -> 200
$ stop.sh
$ status.sh
```

#### Raw outputs

##### cardano-cli query tip (`tip.json`)

```
{
  "block": 931,
  "epoch": 3,
  "era": "Conway",
  "hash": "1841bc6fca1b2ee461c348faecefa41074eae92afbe67c23d24b43e68ee9a664",
  "slot": 934,
  "slotInEpoch": 34,
  "slotsToEpochEnd": 266,
  "syncProgress": "100.00"
}
```

##### slot.py info (`slot-info.json`)

```
{
  "genesis": "/tmp/pop-ydk/local-clusters/default/node/genesis/shelley-genesis.json",
  "networkMagic": 42,
  "systemStart": "2026-10-02T23:45:44Z",
  "systemStartPosixMs": 1790984744000,
  "slotLengthMs": 1000,
  "epochLength": 300,
  "securityParam": 1200,
  "activeSlotsCoeff": 1.0,
  "stabilityWindowSlots": 3600,
  "randomnessStabilisationWindowSlots": 4800,
  "nowPosixMs": 1790985679476,
  "nowSlot": 935,
  "nowEpoch": 3,
  "nowDay": 20729
}
```

##### Ogmios queryLedgerState/eraSummaries (`ogmios-era-summaries.json`)

```
{
  "jsonrpc": "2.0",
  "method": "queryLedgerState/eraSummaries",
  "result": [
    {
      "start": {
        "time": {
          "seconds": 0
        },
        "slot": 0,
        "epoch": 0
      },
      "end": {
        "time": {
          "seconds": 0
        },
        "slot": 0,
        "epoch": 0
      },
      "parameters": {
        "epochLength": 100,
        "slotLength": {
          "milliseconds": 1000
        },
        "safeZone": 20
      }
    },
    {
      "start": {
        "time": {
          "seconds": 0
        },
        "slot": 0,
        "epoch": 0
      },
      "end": {
        "time": {
          "seconds": 0
        },
        "slot": 0,
        "epoch": 0
      },
      "parameters": {
        "epochLength": 300,
        "slotLength": {
          "milliseconds": 1000
        },
        "safeZone": 3600
      }
    },
    {
      "start": {
        "time": {
          "seconds": 0
        },
        "slot": 0,
        "epoch": 0
      },
      "end": {
        "time": {
          "seconds": 0
        },
        "slot": 0,
        "epoch": 0
      },
      "parameters": {
        "epochLength": 300,
        "slotLength": {
          "milliseconds": 1000
        },
        "safeZone": 3600
      }
    },
    {
      "start": {
        "time": {
          "seconds": 0
        },
        "slot": 0,
        "epoch": 0
      },
      "end": {
        "time": {
          "seconds": 0
        },
        "slot": 0,
        "epoch": 0
      },
      "parameters": {
        "epochLength": 300,
        "slotLength": {
          "milliseconds": 1000
        },
        "safeZone": 3600
      }
    },
    {
      "start": {
        "time": {
          "seconds": 0
        },
        "slot": 0,
        "epoch": 0
      },
      "end": {
        "time": {
          "seconds": 0
        },
        "slot": 0,
        "epoch": 0
      },
      "parameters": {
        "epochLength": 300,
        "slotLength": {
          "milliseconds": 1000
        },
        "safeZone": 3600
      }
    },
    {
      "start": {
        "time": {
          "seconds": 0
        },
        "slot": 0,
        "epoch": 0
      },
      "end": {
        "time": {
          "seconds": 0
        },
        "slot": 0,
        "epoch": 0
      },
      "parameters": {
        "epochLength": 300,
        "slotLength": {
          "milliseconds": 1000
        },
        "safeZone": 3600
      }
    },
    {
      "start": {
        "time": {
          "seconds": 0
        },
        "slot": 0,
        "epoch": 0
      },
      "end": {
        "time": {
          "seconds": 4800
        },
        "slot": 4800,
        "epoch": 16
      },
      "parameters": {
        "epochLength": 300,
        "slotLength": {
          "milliseconds": 1000
        },
        "safeZone": 3600
      }
    }
  ],
  "id": 1
}
```

##### Submitted definition metadata, decoded (`definition.meta.diag.txt`)

```
{17: [0, [{0: 5, 1: [0, h'a2417e8c48f7ac00ce72158ea702d474df25ec5c2ccb49b58f27658e'], 2: "PoC devnet check: one person, one vote", 3: "Integer-keyed CIP-179 v5 survey with personhood policy (key 9).", 4: [4], 5: 9, 6: [0], 7: [[1, "Do you support the proposal?", ["YES", "NO", "ABSTAIN"]]], 9: [h'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', h'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', [[h'cccccccccccccccccccccccccccccccccccccccccccccccccccccccc', h'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd']], 0]}]]}
$: keys [17] types ['int']
$[17][1][0]: keys [0, 1, 2, 3, 4, 5, 6, 7, 9] types ['int']
```

##### Yaci Store GET /txs/{hash}, definition tx (`definition.yaci-tx.json`)

```
{
  "hash": "afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021",
  "block_height": 936,
  "slot": 939,
  "inputs": [
    {
      "tx_hash": "e9eea018191b1be4330713839799291b48bcad6a591b5b4698ad5ac0f0517932",
      "output_index": 0,
      "address": "addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj",
      "stake_address": null,
      "amount": [
        {
          "unit": "lovelace",
          "policy_id": null,
          "asset_name": "lovelace",
          "quantity": "1000000000"
        }
      ],
      "data_hash": null,
      "inline_datum": null,
      "script_ref": null,
      "reference_script_hash": null,
      "inline_datum_json": null
    }
  ],
  "outputs": [
    {
      "tx_hash": "afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021",
      "output_index": 0,
      "address": "addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj",
      "stake_address": null,
      "amount": [
        {
          "unit": "lovelace",
          "policy_id": null,
          "asset_name": "lovelace",
          "quantity": "999804491"
        }
      ],
      "data_hash": null,
      "inline_datum": null,
      "script_ref": null,
      "reference_script_hash": null,
      "inline_datum_json": null
    }
  ],
  "utxo_count": 1,
  "total_output": 999804491,
  "fees": 195509,
  "ttl": 0,
  "auxiliary_data_hash": "2caaef0beb3eb53ff718f4889ec3618c6046301a78836e49d38e567f4aba4d70",
  "validity_interval_start": 0,
  "script_data_hash": null,
  "collateral_inputs": [],
  "required_signers": null,
  "netowrk_id": 0,
  "collateral_return": null,
  "total_collateral": null,
  "reference_inputs": [],
  "invalid": false
}
```

##### Yaci Store GET /txs/{hash}/metadata/cbor (`definition.yaci-metadata-cbor.json`)

```
[
  {
    "block_number": 936,
    "block_time": 1790985683,
    "label": "17",
    "metadata": "a111820081a90005018200581ca2417e8c48f7ac00ce72158ea702d474df25ec5c2ccb49b58f27658e027826506f43206465766e657420636865636b3a206f6e6520706572736f6e2c206f6e6520766f746503783f496e74656765722d6b65796564204349502d31373920763520737572766579207769746820706572736f6e686f6f6420706f6c69637920286b65792039292e048104050906810007818301781c446f20796f7520737570706f7274207468652070726f706f73616c3f8363594553624e4f674142535441494e0984581caaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa5820bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb8182581ccccccccccccccccccccccccccccccccccccccccccccccccccccccccc5820dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd00",
    "slot": 939
  }
]
```

##### Yaci Store GET /txs/{hash}/metadata (`definition.yaci-metadata-json.json`)

```
[
  {
    "block_number": 936,
    "block_time": 1790985683,
    "label": "17",
    "body": [
      0,
      [
        {
          "0": 5,
          "1": [
            0,
            "0xa2417e8c48f7ac00ce72158ea702d474df25ec5c2ccb49b58f27658e"
          ],
          "2": "PoC devnet check: one person, one vote",
          "3": "Integer-keyed CIP-179 v5 survey with personhood policy (key 9).",
          "4": [
            4
          ],
          "5": 9,
          "6": [
            0
          ],
          "7": [
            [
              1,
              "Do you support the proposal?",
              [
                "YES",
                "NO",
                "ABSTAIN"
              ]
            ]
          ],
          "9": [
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            [
              [
                "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
              ]
            ],
            0
          ]
        }
      ]
    ],
    "json_metadata": [
      0,
      [
        {
          "0": 5,
          "1": [
            0,
            "0xa2417e8c48f7ac00ce72158ea702d474df25ec5c2ccb49b58f27658e"
          ],
          "2": "PoC devnet check: one person, one vote",
          "3": "Integer-keyed CIP-179 v5 survey with personhood policy (key 9).",
          "4": [
            4
          ],
          "5": 9,
          "6": [
            0
          ],
          "7": [
            [
              1,
              "Do you support the proposal?",
              [
                "YES",
                "NO",
                "ABSTAIN"
              ]
            ]
          ],
          "9": [
            "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            [
              [
                "0xcccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
                "0xdddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"
              ]
            ],
            0
          ]
        }
      ]
    ],
    "slot": 939
  }
]
```

##### Ogmios block of the definition tx (`definition.ogmios-block.json`)

```
{
  "height": 936,
  "slot": 939,
  "id": "205b80b904b60bf373996cb732f17d17e7532fed35cf4683fbe4dec8cf5c07c2",
  "transactions": [
    {
      "index": 0,
      "id": "afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021",
      "valid": true,
      "spends": "inputs",
      "requiredExtraSignatories": [
        "a2417e8c48f7ac00ce72158ea702d474df25ec5c2ccb49b58f27658e"
      ],
      "metadataLabels": [
        "17"
      ],
      "metadata": {
        "hash": "2caaef0beb3eb53ff718f4889ec3618c6046301a78836e49d38e567f4aba4d70",
        "labels": {
          "17": {
            "json": [
              0,
              [
                {
                  "0": 5,
                  "2": "PoC devnet check: one person, one vote",
                  "3": "Integer-keyed CIP-179 v5 survey with personhood policy (key 9).",
                  "4": [
                    4
                  ],
                  "5": 9,
                  "6": [
                    0
                  ],
                  "7": [
                    [
                      1,
                      "Do you support the proposal?",
                      [
                        "YES",
                        "NO",
                        "ABSTAIN"
                      ]
                    ]
                  ]
                }
              ]
            ]
          }
        }
      },
      "withdrawals": {},
      "validityInterval": {}
    }
  ]
}
```

##### Kupo GET /metadata/{slot}?transaction_id= (`definition.kupo-metadata.json`)

```
[
  {
    "hash": "2caaef0beb3eb53ff718f4889ec3618c6046301a78836e49d38e567f4aba4d70",
    "raw": "d90103a100a111820081a761300561327826506f43206465766e657420636865636b3a206f6e6520706572736f6e2c206f6e6520766f74656133783f496e74656765722d6b65796564204349502d31373920763520737572766579207769746820706572736f6e686f6f6420706f6c69637920286b65792039292e61348104613509613681006137818301781c446f20796f7520737570706f7274207468652070726f706f73616c3f8363594553624e4f674142535441494e",
    "schema": {
      "17": {
        "list": [
          {
            "int": 0
          },
          {
            "list": [
              {
                "map": [
                  {
                    "k": {
                      "string": "0"
                    },
                    "v": {
                      "int": 5
                    }
                  },
                  {
                    "k": {
                      "string": "2"
                    },
                    "v": {
                      "string": "PoC devnet check: one person, one vote"
                    }
                  },
                  {
                    "k": {
                      "string": "3"
                    },
                    "v": {
                      "string": "Integer-keyed CIP-179 v5 survey with personhood policy (key 9)."
                    }
                  },
                  {
                    "k": {
                      "string": "4"
                    },
                    "v": {
                      "list": [
                        {
                          "int": 4
                        }
                      ]
                    }
                  },
                  {
                    "k": {
                      "string": "5"
                    },
                    "v": {
                      "int": 9
                    }
                  },
                  {
                    "k": {
                      "string": "6"
                    },
                    "v": {
                      "list": [
                        {
                          "int": 0
                        }
                      ]
                    }
                  },
                  {
                    "k": {
                      "string": "7"
                    },
                    "v": {
                      "list": [
                        {
                          "list": [
                            {
                              "int": 1
                            },
                            {
                              "string": "Do you support the proposal?"
                            },
                            {
                              "list": [
                                {
                                  "string": "YES"
                                },
                                {
                                  "string": "NO"
                                },
                                {
                                  "string": "ABSTAIN"
                                }
                              ]
                            }
                          ]
                        }
                      ]
                    }
                  }
                ]
              }
            ]
          }
        ]
      }
    }
  }
]
```

##### Yaci Store GET /txs/{hash}, Keyholder response tx (`response.yaci-tx.json`)

```
{
  "hash": "b0eca79a6d44a73c6981354be5f8e706488b472eeb804542fa724036e7740f4b",
  "block_height": 939,
  "slot": 942,
  "inputs": [
    {
      "tx_hash": "afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021",
      "output_index": 0,
      "address": "addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj",
      "stake_address": null,
      "amount": [
        {
          "unit": "lovelace",
          "policy_id": null,
          "asset_name": "lovelace",
          "quantity": "999804491"
        }
      ],
      "data_hash": null,
      "inline_datum": null,
      "script_ref": null,
      "reference_script_hash": null,
      "inline_datum_json": null
    }
  ],
  "outputs": [
    {
      "tx_hash": "b0eca79a6d44a73c6981354be5f8e706488b472eeb804542fa724036e7740f4b",
      "output_index": 0,
      "address": "addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj",
      "stake_address": null,
      "amount": [
        {
          "unit": "lovelace",
          "policy_id": null,
          "asset_name": "lovelace",
          "quantity": "999620114"
        }
      ],
      "data_hash": null,
      "inline_datum": null,
      "script_ref": null,
      "reference_script_hash": null,
      "inline_datum_json": null
    }
  ],
  "utxo_count": 1,
  "total_output": 999620114,
  "fees": 184377,
  "ttl": 0,
  "auxiliary_data_hash": "599dacfe33b6b45e46d9d79895702f344a19c6f2907f8e89cb4fb608845bacca",
  "validity_interval_start": 0,
  "script_data_hash": null,
  "collateral_inputs": [],
  "required_signers": null,
  "netowrk_id": 0,
  "collateral_return": null,
  "total_collateral": null,
  "reference_inputs": [],
  "invalid": false
}
```

##### Yaci Store GET /txs/{hash}/metadata/cbor, response (`response.yaci-metadata-cbor.json`)

```
[
  {
    "block_number": 939,
    "block_time": 1790985686,
    "label": "17",
    "metadata": "a111820181a5000501825820afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021000204038200581c3a6e5a83f7b203c5f9abacc5a514cea567db4d206c700f2fb25c5057048183010000",
    "slot": 942
  }
]
```

##### Chained txs as submitted (`order.chain.json`)

```
{
  "txids": [
    "3982bf6fd70448b244d3ea7e4852cf74fa3c4111fd8ed47f01b64f64599ef7b0",
    "73e35cfa3eca4002914561c28754c1829caec2ae2ee668201db2cd1941bfd418",
    "8b605c86ca476d3cf1197dcc1d5c795c8ccf4f1b6cc96e7e3c53375dfcd7b59d",
    "cfd4426b342555d63aad40a3badd20dbdf9ee18f65eb06467849bac0a70a7b04",
    "ded9c261df8a5bdcfb932b61498b4972381e3075985ed81ff0f9f80f4bff6a2b"
  ],
  "finalUtxo": "ded9c261df8a5bdcfb932b61498b4972381e3075985ed81ff0f9f80f4bff6a2b#0",
  "finalLovelace": 998370114,
  "submit": [
    {
      "txid": "3982bf6fd70448b244d3ea7e4852cf74fa3c4111fd8ed47f01b64f64599ef7b0",
      "http": 202,
      "ms": 90.3
    },
    {
      "txid": "73e35cfa3eca4002914561c28754c1829caec2ae2ee668201db2cd1941bfd418",
      "http": 202,
      "ms": 7.2
    },
    {
      "txid": "8b605c86ca476d3cf1197dcc1d5c795c8ccf4f1b6cc96e7e3c53375dfcd7b59d",
      "http": 202,
      "ms": 5.1
    },
    {
      "txid": "cfd4426b342555d63aad40a3badd20dbdf9ee18f65eb06467849bac0a70a7b04",
      "http": 202,
      "ms": 5.1
    },
    {
      "txid": "ded9c261df8a5bdcfb932b61498b4972381e3075985ed81ff0f9f80f4bff6a2b",
      "http": 202,
      "ms": 6.6
    }
  ]
}
```

##### Block listing `order.block941.yaci-txs.json`

```
[
  {
    "tx_hash": "3982bf6fd70448b244d3ea7e4852cf74fa3c4111fd8ed47f01b64f64599ef7b0",
    "block_number": 941,
    "slot": 944,
    "output_addresses": [
      "addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj"
    ],
    "total_output": 999370114,
    "fee": 250000
  },
  {
    "tx_hash": "73e35cfa3eca4002914561c28754c1829caec2ae2ee668201db2cd1941bfd418",
    "block_number": 941,
    "slot": 944,
    "output_addresses": [
      "addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj"
    ],
    "total_output": 999120114,
    "fee": 250000
  },
  {
    "tx_hash": "8b605c86ca476d3cf1197dcc1d5c795c8ccf4f1b6cc96e7e3c53375dfcd7b59d",
    "block_number": 941,
    "slot": 944,
    "output_addresses": [
      "addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj"
    ],
    "total_output": 998870114,
    "fee": 250000
  },
  {
    "tx_hash": "cfd4426b342555d63aad40a3badd20dbdf9ee18f65eb06467849bac0a70a7b04",
    "block_number": 941,
    "slot": 944,
    "output_addresses": [
      "addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj"
    ],
    "total_output": 998620114,
    "fee": 250000
  },
  {
    "tx_hash": "ded9c261df8a5bdcfb932b61498b4972381e3075985ed81ff0f9f80f4bff6a2b",
    "block_number": 941,
    "slot": 944,
    "output_addresses": [
      "addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj"
    ],
    "total_output": 998370114,
    "fee": 250000
  }
]
```

##### Block listing `order.block941.ogmios.json`

```
{
  "height": 941,
  "slot": 944,
  "id": "743f758fabd6187d118dd7e9d353469cd88f78d2a9c32e0dcc243455ee966ccb",
  "transactions": [
    {
      "index": 0,
      "id": "3982bf6fd70448b244d3ea7e4852cf74fa3c4111fd8ed47f01b64f64599ef7b0",
      "valid": true,
      "spends": "inputs",
      "requiredExtraSignatories": [
        "3a6e5a83f7b203c5f9abacc5a514cea567db4d206c700f2fb25c5057"
      ],
      "metadataLabels": [
        "17"
      ],
      "metadata": {
        "hash": "599dacfe33b6b45e46d9d79895702f344a19c6f2907f8e89cb4fb608845bacca",
        "labels": {
          "17": {
            "json": [
              1,
              [
                {
                  "0": 5,
                  "2": 4,
                  "4": [
                    [
                      1,
                      0,
                      0
                    ]
                  ]
                }
              ]
            ]
          }
        }
      },
      "withdrawals": {},
      "validityInterval": {}
    },
    {
      "index": 1,
      "id": "73e35cfa3eca4002914561c28754c1829caec2ae2ee668201db2cd1941bfd418",
      "valid": true,
      "spends": "inputs",
      "requiredExtraSignatories": [
        "3a6e5a83f7b203c5f9abacc5a514cea567db4d206c700f2fb25c5057"
      ],
      "metadataLabels": [
        "17"
      ],
      "metadata": {
        "hash": "96cbaf1467b4a9c13e6af4fe738873562eb1d489560dafbbaf03911df1ee503e",
        "labels": {
          "17": {
            "json": [
              1,
              [
                {
                  "0": 5,
                  "2": 4,
                  "4": [
                    [
                      1,
                      0,
                      1
                    ]
                  ]
                }
              ]
            ]
          }
        }
      },
      "withdrawals": {},
      "validityInterval": {}
    },
    {
      "index": 2,
      "id": "8b605c86ca476d3cf1197dcc1d5c795c8ccf4f1b6cc96e7e3c53375dfcd7b59d",
      "valid": true,
      "spends": "inputs",
      "requiredExtraSignatories": [
        "3a6e5a83f7b203c5f9abacc5a514cea567db4d206c700f2fb25c5057"
      ],
      "metadataLabels": [
        "17"
      ],
      "metadata": {
        "hash": "4b99c958300e91141b7f3de94e1cf90b0c96cc6b6f021432394347c7b85ccaa2",
        "labels": {
          "17": {
            "json": [
              1,
              [
                {
                  "0": 5,
                  "2": 4,
                  "4": [
                    [
                      1,
                      0,
                      2
                    ]
                  ]
                }
              ]
            ]
          }
        }
      },
      "withdrawals": {},
      "validityInterval": {}
    },
    {
      "index": 3,
      "id": "cfd4426b342555d63aad40a3badd20dbdf9ee18f65eb06467849bac0a70a7b04",
      "valid": true,
      "spends": "inputs",
      "requiredExtraSignatories": [
        "3a6e5a83f7b203c5f9abacc5a514cea567db4d206c700f2fb25c5057"
      ],
      "metadataLabels": [
        "17"
      ],
      "metadata": {
        "hash": "599dacfe33b6b45e46d9d79895702f344a19c6f2907f8e89cb4fb608845bacca",
        "labels": {
          "17": {
            "json": [
              1,
              [
                {
                  "0": 5,
                  "2": 4,
                  "4": [
                    [
                      1,
                      0,
                      0
                    ]
                  ]
                }
              ]
            ]
          }
        }
      },
      "withdrawals": {},
      "validityInterval": {}
    },
    {
      "index": 4,
      "id": "ded9c261df8a5bdcfb932b61498b4972381e3075985ed81ff0f9f80f4bff6a2b",
      "valid": true,
      "spends": "inputs",
      "requiredExtraSignatories": [
        "3a6e5a83f7b203c5f9abacc5a514cea567db4d206c700f2fb25c5057"
      ],
      "metadataLabels": [
        "17"
      ],
      "metadata": {
        "hash": "96cbaf1467b4a9c13e6af4fe738873562eb1d489560dafbbaf03911df1ee503e",
        "labels": {
          "17": {
            "json": [
              1,
              [
                {
                  "0": 5,
                  "2": 4,
                  "4": [
                    [
                      1,
                      0,
                      1
                    ]
                  ]
                }
              ]
            ]
          }
        }
      },
      "withdrawals": {},
      "validityInterval": {}
    }
  ]
}
```

##### Label-17 paging (`paging.json`)

```
{
  "full": [
    "3982bf6fd70448b244d3ea7e4852cf74fa3c4111fd8ed47f01b64f64599ef7b0",
    "73e35cfa3eca4002914561c28754c1829caec2ae2ee668201db2cd1941bfd418",
    "8b605c86ca476d3cf1197dcc1d5c795c8ccf4f1b6cc96e7e3c53375dfcd7b59d",
    "cfd4426b342555d63aad40a3badd20dbdf9ee18f65eb06467849bac0a70a7b04",
    "ded9c261df8a5bdcfb932b61498b4972381e3075985ed81ff0f9f80f4bff6a2b",
    "b0eca79a6d44a73c6981354be5f8e706488b472eeb804542fa724036e7740f4b",
    "afcbc4cbefadd11ce909b3c111722a27ab08237115b7b9ee810bab1d2044b021"
  ],
  "pages": {
    "1": [
      "ded9c261",
      "cfd4426b"
    ],
    "2": [
      "ded9c261",
      "8b605c86"
    ],
    "3": [
      "3982bf6f",
      "b0eca79a"
    ],
    "4": [
      "afcbc4cb"
    ]
  },
  "page0": [
    "ded9c261",
    "cfd4426b"
  ]
}
```

##### is_valid=false tx: Yaci Store GET /txs/{hash} (`invalid.yaci-tx.json`)

```
{
  "hash": "240d7256c0592b3672cfaa98702a1898be2ab4b2073ca6b9988abf7a284266bf",
  "block_height": 945,
  "slot": 948,
  "inputs": [
    {
      "tx_hash": "094f82baff0cae17d3865b2e6c6915201b724f4edbb05b95393c0f1d422bd071",
      "output_index": 0,
      "address": "addr_test1wr4mrzsjwa6pquu0m6480mq06kpxsht80d4nfh56dcak6lsejdm28",
      "stake_address": null,
      "amount": [
        {
          "unit": "lovelace",
          "policy_id": null,
          "asset_name": "lovelace",
          "quantity": "5000000"
        }
      ],
      "data_hash": null,
      "inline_datum": "00",
      "script_ref": null,
      "reference_script_hash": null,
      "inline_datum_json": {
        "int": 0
      }
    }
  ],
  "outputs": [
    {
      "tx_hash": "240d7256c0592b3672cfaa98702a1898be2ab4b2073ca6b9988abf7a284266bf",
      "output_index": 0,
      "address": null,
      "stake_address": null,
      "amount": null,
      "data_hash": null,
      "inline_datum": null,
      "script_ref": null,
      "reference_script_hash": null,
      "inline_datum_json": null
    }
  ],
  "utxo_count": 1,
  "total_output": 0,
  "fees": 5000000,
  "ttl": 0,
  "auxiliary_data_hash": "147de252b96b50118103207d77b10bc70894528b1bf2a769191d30fb817cf4ff",
  "validity_interval_start": 0,
  "script_data_hash": "94d5ac4dbc43eb7259b2d310e2d6e60b651b30ba2ea7d3f7fc4ee085294a5476",
  "collateral_inputs": [
    {
      "tx_hash": "094f82baff0cae17d3865b2e6c6915201b724f4edbb05b95393c0f1d422bd071",
      "output_index": 1,
      "address": "addr_test1vrnukt5te4lffvn4z5m6tn55ta9ahsrkuq39eex0e8a0yacwwzcxj",
      "stake_address": null,
      "amount": [
        {
          "unit": "lovelace",
          "policy_id": null,
          "asset_name": "lovelace",
          "quantity": "5000000"
        }
      ],
      "data_hash": null,
      "inline_datum": null,
      "script_ref": null,
      "reference_script_hash": null,
      "inline_datum_json": null
    }
  ],
  "required_signers": null,
  "netowrk_id": 0,
  "collateral_return": null,
  "total_collateral": null,
  "reference_inputs": [],
  "invalid": false
}
```

##### is_valid=false tx: other Yaci Store calls (`invalid.yaci-extra.json`)

```
{
  "metadata_cbor": [],
  "redeemers": [],
  "block_txs_status": 500,
  "block_txs": {
    "timestamp": 1790985693336,
    "status": 500,
    "error": "Internal Server Error",
    "path": "/api/v1/blocks/945/txs"
  }
}
```

##### is_valid=false tx: Ogmios block (`invalid.ogmios-block.json`)

```
{
  "height": 945,
  "slot": 948,
  "id": "adbb01b901a883fd9f43393772c5957d591ada4fa0e2280244a54d8825eef01a",
  "transactions": [
    {
      "index": 0,
      "id": "240d7256c0592b3672cfaa98702a1898be2ab4b2073ca6b9988abf7a284266bf",
      "valid": false,
      "spends": "collaterals",
      "requiredExtraSignatories": [
        "a7ab20fb1cc09f39d69a251048c9b67098ef498072cfecba9e356689"
      ],
      "metadataLabels": [
        "17"
      ],
      "metadata": {
        "hash": "147de252b96b50118103207d77b10bc70894528b1bf2a769191d30fb817cf4ff",
        "labels": {
          "17": {
            "json": [
              1,
              [
                {
                  "0": 5,
                  "2": 4,
                  "4": [
                    [
                      1,
                      0,
                      1
                    ]
                  ]
                }
              ]
            ]
          }
        }
      },
      "withdrawals": {},
      "validityInterval": {}
    }
  ]
}
```

##### Startup output of ./reset.sh (`start.out.txt`)

```
node    ok   epoch=3 slot=934 block=931 era=Conway
ogmios  ok   version=v7.0.0 (ef123abd) sync=1.0
kupo    ok   version=v2.12.0+491918 checkpoint=934
store   ok   height=931 slot=934 epoch=3
systemStart 2026-10-02T23:45:44Z  slotLength 1000 ms  epochLength 300  k 1200  f 1.0  stability window 3600 slots  now: slot 934, epoch 3
endpoints:  YACI_STORE_URL=http://localhost:8080/api/v1  OGMIOS_URL=http://localhost:1337  KUPO_URL=http://localhost:1442  ADMIN_URL=http://localhost:10000
socket:     CARDANO_NODE_SOCKET_PATH=/tmp/pop-ydk/local-clusters/default/node/node.sock  (testnet magic 42)
client env: source /Users/etairi/dev/research/cardano/devnet/env.sh

[00:00:40Z] devnet is not running (stale pid files removed)
[00:00:40Z] cluster data deleted
[00:00:40Z] starting devnet (fresh) with fresh.cmds; log: /Users/etairi/dev/research/cardano/devnet/logs/yaci-cli-20261003T000040Z.log
[00:00:41Z] waiting... (0s) last log line: 
[00:00:56Z] waiting... (15s) last log line: ✅ Starting node from directory : /tmp/pop-ydk/local-clusters/default/node
[00:01:13Z] waiting... (32s) last log line: ✅ Yaci Store synced to chain tip (indexer height 924, node height 924, lag 0)
[00:01:18Z] devnet ready after 38s (fresh)
```

##### ./status.sh while running (`status.out.txt`)

```
devnet: RUNNING

  PID  PPID  PGID    RSS ELAPSED COMMAND
61367     1 61367  69168   00:38 /Users/etairi/dev/research/cardano/devnet/node_modules/@bloxbean/yaci-devkit-macos-arm64/yaci-cli -Dspring.config.imp
61831 61367 61367   1184   00:24 sh node.sh
61832 61831 61367 108300   00:24 /tmp/pop-ydk/cardano-node/bin/cardano-node run --config configuration.json --topology topology.json --database-path d
61833 61831 61367    224   00:24 tee -a node.log
61918 61367 61367   1184   00:21 sh submit-api.sh
61920 61918 61367   4000   00:21 /tmp/pop-ydk/cardano-node/bin/cardano-submit-api --config submit-api-config.yaml --testnet-magic 42 --socket-path nod
62065 61367 61367   1184   00:17 sh ogmios.sh
62066 62065 61367  84192   00:17 /tmp/pop-ydk/components/ogmios/bin/ogmios --node-socket node/node.sock --node-config node/configuration.json --host 0
62119 61367 61367   1200   00:16 sh kupo.sh
62120 62119 61367  79712   00:16 /tmp/pop-ydk/components/kupo/bin/kupo --ogmios-host 0.0.0.0 --ogmios-port 1337 --host 0.0.0.0 --port 1442 --since ori
62121 61367 61367 338464   00:15 /tmp/pop-ydk/components/store/yaci-store-n2c

listening TCP ports:
  *:10000  yaci-cli (pid 61367)
  *:1337  ogmios (pid 62066)
  *:1442  kupo (pid 62120)
  *:3001  cardano-n (pid 61832)
  *:62941  cardano-s (pid 61920)
  *:62948  yaci-stor (pid 62121)
  *:8080  yaci-stor (pid 62121)
  *:8090  cardano-s (pid 61920)
  127.0.0.1:12788  cardano-n (pid 61832)
  127.0.0.1:12798  cardano-n (pid 61832)

health:
  node    ok   epoch=3 slot=934 block=931 era=Conway
  ogmios  ok   version=v7.0.0 (ef123abd) sync=1.0
  kupo    ok   version=v2.12.0+491918 checkpoint=934
  store   ok   height=931 slot=934 epoch=3

systemStart 2026-10-02T23:45:44Z  slotLength 1000 ms  epochLength 300  k 1200  f 1.0  stability window 3600 slots  now: slot 934, epoch 3
admin status: initialized
yaci-cli log: /Users/etairi/dev/research/cardano/devnet/logs/yaci-cli-20261003T000040Z.log
```

##### order.listing details

```
{
  "blocks": [
    {
      "block": 941,
      "yaci": [
        "3982bf6f",
        "73e35cfa",
        "8b605c86",
        "cfd4426b",
        "ded9c261"
      ],
      "ogmios": [
        "3982bf6f",
        "73e35cfa",
        "8b605c86",
        "cfd4426b",
        "ded9c261"
      ],
      "dependencyOrder": [
        "3982bf6f",
        "73e35cfa",
        "8b605c86",
        "cfd4426b",
        "ded9c261"
      ],
      "hashSorted": [
        "3982bf6f",
        "73e35cfa",
        "8b605c86",
        "cfd4426b",
        "ded9c261"
      ],
      "kupoTransactionIndex": {
        "ded9c261": 4,
        "cfd4426b": 3,
        "8b605c86": 2,
        "73e35cfa": 1,
        "3982bf6f": 0
      }
    }
  ]
}
```

### Lifecycle regression tests: lifecycle-20261003T000145Z

Generated by `verify/lifecycle.py`. Duration 112 s. Result: 13 PASS, 0 FAIL.

Environment: `{"date": "2026-10-03T00:01:45+00:00", "uptime": "17:01  up 3 days,  9:01, 1 user, load averages: 12.41 9.04 6.63", "machine": "Darwin 27.0.0 arm64", "cardano-node": "cardano-node 11.0.1 - darwin-x86_64 - ghc-9.6", "cardano-cli": "cardano-cli 11.0.0.0 - darwin-x86_64 - ghc-9.6", "ogmios": "v7.0.0 (ef123abd)", "kupo": "v2.12.0+491918", "yaci-devkit": "tag=0.12.0-beta5", "node": "v24.13.0", "python": "3.14.8"}`; uptime at end `17:03  up 3 days,  9:03, 1 user, load averages: 8.67 9.15 6.99`.

| status | check | result |
|---|---|---|
| PASS | `unit.procs` | verify/test_procs.py exit 0: OK |
| PASS | `unit.lib` | 15 of 15 harness assertions pass; [] |
| PASS | `args.start` | ./start.sh --timeout abc -> exit 1, '[00:01:46Z] ERROR: --timeout needs a positive integer number of seconds, got 'abc''; no launch (logs/yaci-cli.log unchanged: True; status.sh --quiet 1) |
| PASS | `args.topup` | topup.sh 00 -> exit 1 '[00:01:46Z] ERROR: <ada> must be a positive integer of at most 11 digits, got '00''; topup.sh 007 (devnet stopped) -> exit 1 '[00:01:46Z] ERROR: the devnet is not running (./start.sh)' (validation passed) |
| PASS | `client.stopped` | client [63987] = $CARDANO_CLI conway transaction txid (waiting on stdin): status.sh exit 1 'devnet: STOPPED'; stop.sh exit 0 '[00:01:47Z] devnet is not running (stale pid files removed)'; client still alive after stop.sh: True |
| PASS | `client.stopped.poll` | 40 x status.sh --quiet with a client polling query tip every 0.2 s: exit codes {1: 40} (client cardano-cli visible at 6 of the 40 calls) |
| PASS | `client.poll_start` | ./start.sh while a client polls query tip every 0.1 s: exit 0 after 36s; '['[00:02:28Z] devnet ready after 35s (fresh)']' |
| PASS | `session` | 11 devnet processes, process groups ['64916'] = devnet.pgid 64916 (leader: yaci-cli); caller's group 63773; last-start.json pgid 64916; rules ['component', 'group', 'yaci-cli'] |
| PASS | `args.reset` | ./reset.sh --timeout abc on the running devnet -> exit 1 ' ERROR: --timeout needs a positive integer number of seconds, got 'abc''; afterwards status.sh --quiet 0, systemStart unchanged: True |
| PASS | `topup.leading0` | ./topup.sh <addr> 007 -> exit 0; node balance 7000000 lovelace; '['[00:02:30Z] topup accepted: {"address":"addr_test1vq37g05vqdj5v9w99v8zuq5vnqdfnjjgzwa9ekawwhw8djsae8zne","adaAmount":7.0,"status":true,"message":"Topup successful"}']' |
| PASS | `sigint` | start.sh got SIGINT (to its process group) 20 s after launch with 10 devnet processes up: exit 130 after 0.0s with the background message: True; devnet healthy 7s later: True; devnet groups ['66486'] vs start.sh's group 66448 |
| PASS | `lock.concurrent` | two ./start.sh launched together: exit codes [0, 1]; the other one: [' waiting for the devnet lifecycle lock, held by pid 67104 (start.sh) since 00:03:02Z'] then [' ERROR: the devnet is already running (pids: 67155 67347 67348 67349 67359 67360 67420 67421 67444 67445 67451); use ./stop.sh or ./reset.sh']; yaci-cli processes 1; winner ready: True |
| PASS | `stop` | ./stop.sh exit 0; status.sh --quiet 1; independent scan clean: True; '[' kill -TERM 67155 67347 67348 67349 67359 67360 67420 67421 67444 67445 67451 (and process group 67155)']' |

