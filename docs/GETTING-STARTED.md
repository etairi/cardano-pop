# Getting started

How to install, build, test and run the proof of concept: natively on macOS (Apple silicon) and
Linux x86_64, or in Docker on any other platform. Commands run from the repository root. The
[README](../README.md) has the short version.

**Contents:** [Requirements](#requirements) · [Tools on Linux](#tools-on-linux-x86_64) ·
[Clone](#1-clone-this-repository-and-zkbk) · [Build and test](#2-build-and-test) ·
[Keys](#3-check-the-groth16-keys) · [Devnet](#4-install-the-devnet-once) ·
[Demo](#5-run-the-demo) · [Outputs](#outputs) · [Docker](#docker) ·
[Web UI](#web-ui-for-live-demos) · [Offline tally](#re-running-a-recorded-tally-offline) ·
[Using `pop`](#using-pop-directly)

## Requirements

The devnet's programs (Yaci DevKit's `yaci-cli`) are published for macOS arm64 and Linux x86_64
only, so the devnet runs natively on these two platforms; every other platform runs the proof of
concept in a Docker image. The devnet scripts refuse other platforms with a message that says so.

| platform | how | tested |
|---|---|---|
| macOS on Apple silicon (arm64), with Rosetta 2 | native; the devnet's cardano-node is the DevKit's x86_64 macOS build (`softwareupdate --install-rosetta`) | macOS 27.0.1 on an Apple M4: every recorded run in `demo/output/` |
| Linux x86_64 with glibc ≥ 2.34 (for example Ubuntu 22.04 or later, Debian 12 or later) | native ([tools on Linux](#tools-on-linux-x86_64)) | Ubuntu 24.04.5 (glibc 2.39), following [tools on Linux](#tools-on-linux-x86_64) and steps 1–5 (this repository copied in rather than cloned): 265 tests, `aiken check` (307 checks; Aiken built from source, see below), the keys, `devnet/install.sh`, `demo/run-demo.sh` (self-check passed, 336 s) and the web UI's whole scenario (one person one vote Yes 3 / No 2, stake-weighted No); Ubuntu 22.04.5 (glibc 2.35): the tools, 265 tests, the keys, `devnet/install.sh`, `start.sh`, `status.sh`, `stop.sh`. Both on 2026-10-07 in `linux/amd64` Docker containers on the Apple M4, whose x86_64 code Rosetta translates (Linux kernel 7.0.14 for arm64); not on x86_64 hardware |
| Linux arm64, Intel macOS, Windows | the `linux/amd64` [Docker image](#docker) | Docker Desktop 29.8.1 on the Apple M4, the image emulated by Rosetta (2026-10-07): the build, the web UI driven from the host (prepare, five votes, tally) and `demo` (self-check passed, 327 s). Not run on an x86_64 host (Intel macOS, Windows, Linux), where the image needs no emulation, nor on Linux arm64 (QEMU emulation) |
| Windows with WSL2 and an x86_64 Linux distribution | the native Linux route inside WSL2, with the checkout in the Linux file system (not under `/mnt/c`) | untested |

| | version used | notes |
|---|---|---|
| Rust | 1.99.0 | stable toolchain |
| Aiken | v1.1.24 exactly | expected at `~/.aiken/bin/aiken`, where Aiken's version manager puts it (`aikup install v1.1.24`; or the [release assets](https://github.com/aiken-lang/aiken/releases/tag/v1.1.24): `aiken-aarch64-apple-darwin.tar.gz` on macOS, the statically linked `aiken-x86_64-unknown-linux-musl.tar.gz` on Linux); `pop` and the on-chain scripts take another path from `AIKEN`. Another compiler version can compile different scripts, which `pop onchain build` refuses; do not regenerate `onchain/plutus.json` with it |
| Python 3 | ≥ 3.9 (3.14.8 on macOS; 3.12.3 on Ubuntu 24.04, 3.10.12 on 22.04) | standard library only for the demo, devnet and on-chain scripts; two auxiliary tools need packages: `crates/cip179/tests/data/gen_examples_cbor.py` (`cbor2`) and, optionally, `docs/cip179-extension-examples/tools/validate_vectors.py` (`jsonschema`) |
| Node.js with npm | ≥ 22 (Node 24.13.0 and npm 11.11.0 on macOS; Node 22.23.3 on Linux) | npm installs the devnet (its package declares Node ≥ 20.8); the demo also runs `devnet/verify/ogmios_block.mjs`, which needs the global `WebSocket` of Node ≥ 22 |
| `curl`, `lsof`, `ps`, `bash`, `git` | bash 3.2.57 on macOS; bash 5.2.21 on Ubuntu 24.04, 5.1.16 on 22.04 | macOS's `/bin/bash` is enough; on Linux `ps` comes from procps |
| a C compiler and linker (Linux) | gcc from `build-essential` | Rust links with `cc` on Linux |
| disk | | about 2.6 GB for the devnet on macOS (`devnet/.home`, `devnet/node_modules`), about 2.8 GB on Linux (`.home` 2.5 GB, `node_modules` 321 MB); about 0.45 GB for `target/` after steps 2–3 (measured on a fresh clone on macOS). Each devnet start also leaves a `librocksdbjni*` library (9.4 MB on macOS, 14.8 MB on Linux) and empty `tomcat.*` directories in `$TMPDIR` (`/tmp` on Linux), which the scripts do not delete |

The devnet also needs the TCP ports 1337, 1442, 3001, 8080, 8090 and 10000. The demo also needs
port 41179 on 127.0.0.1, where `pop gov info-action` serves the proposal anchor while `cardano-cli`
builds the transaction (`POP_ANCHOR_PORT` changes it). The checkout path must not contain spaces or
commas. The first build and the devnet install download Rust crates, Aiken's standard library
(v4.0.0), the npm package and the devnet components
([`devnet/README.md`](../devnet/README.md#requirements)).

## Tools on Linux x86_64

On Ubuntu or Debian, as a user with `sudo` (other glibc distributions need the same tools from
their own packages):

```sh
sudo apt-get update
sudo apt-get install -y --no-install-recommends bash ca-certificates curl git python3 lsof procps \
  build-essential xz-utils

# Node.js 22, the official build (or NodeSource's nodejs package for Node 22)
NODE=v22.23.3
curl -fsSLO "https://nodejs.org/dist/$NODE/node-$NODE-linux-x64.tar.xz"
curl -fsSL "https://nodejs.org/dist/$NODE/SHASUMS256.txt" | grep " node-$NODE-linux-x64.tar.xz\$" | sha256sum -c -
sudo tar -xJf "node-$NODE-linux-x64.tar.xz" -C /usr/local --strip-components=1 --no-same-owner

# Rust 1.99.0
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal --default-toolchain 1.99.0
. "$HOME/.cargo/env"

# Aiken v1.1.24, where pop expects it (~/.aiken/bin/aiken)
curl -fsSLO https://github.com/aiken-lang/aiken/releases/download/v1.1.24/aiken-x86_64-unknown-linux-musl.tar.gz
curl -fsSLO https://github.com/aiken-lang/aiken/releases/download/v1.1.24/aiken-x86_64-unknown-linux-musl.tar.gz.sha256
sha256sum -c aiken-x86_64-unknown-linux-musl.tar.gz.sha256
mkdir -p ~/.aiken/bin
tar -xzf aiken-x86_64-unknown-linux-musl.tar.gz -C ~/.aiken/bin --strip-components=1 aiken-x86_64-unknown-linux-musl/aiken
~/.aiken/bin/aiken --version    # aiken v1.1.24+bacbeb3
```

The checksums only guard against a corrupted download (each comes from the same server as its
file). The Docker image ([below](#docker)) installs the same versions, Aiken from source as
described next.

Under Rosetta emulation, that is, an x86_64 Linux container or virtual machine on Apple silicon
(Docker Desktop, for example), Aiken's release binary dies with SIGILL (`Illegal instruction`) in
`aiken check`, while the same binary passes under QEMU's x86_64 emulation. There, build the same
version from source instead (6 to 8 minutes in the test containers):

```sh
sudo apt-get install -y --no-install-recommends pkg-config libssl-dev
cargo install aiken --version 1.1.24 --locked --force --root ~/.aiken    # aiken v1.1.24+unknown
```

`pop onchain build` refuses scripts that differ from the published `onchain/plutus.json`, so a
source build that compiled anything differently would be noticed.

## 1. Clone this repository and zkbk

The Rust crates depend by path on the zkbk fork at `../zkbk`, next to this repository. The PoC was
built and tested at commit `6b52cb5` of the fork's branch `bls12-381-credentials`; the branch has
since gained a commit (`a303de4`) that only adds a doc comment in a test file. This repository is
private, so cloning it needs GitHub access (for example after `gh auth login`, or with an SSH URL);
the zkbk fork is public.

```sh
git clone https://github.com/etairi/cardano-pop.git
git clone --branch bls12-381-credentials https://github.com/etairi/zkbk.git
git -C zkbk checkout 6b52cb5659c1440b0cfc319cfbea40ae2dc7f3d9
cd cardano-pop
```

The third command leaves zkbk on a detached HEAD at the tested commit, as intended; git prints its
detached-HEAD advice.

## 2. Build and test

Neither step needs the devnet:

```sh
cargo test --release --workspace           # 265 tests: pop-core, cip179, pop-cli
(cd onchain && ~/.aiken/bin/aiken check)    # 307 tests of the on-chain code
```

## 3. Check the Groth16 keys

```sh
(cd artifacts/keys && shasum -a 256 -c SHA256SUMS)   # attest.pk: OK … vk.plutus.json: OK
cargo build --release -p pop-cli                       # builds target/release/pop
target/release/pop setup --check-pk
```

On Linux, where `shasum` may be missing, `(cd artifacts/keys && sha256sum -c SHA256SUMS)` does the
same check.

`pop setup --check-pk` keeps the keys, loads the proving key and checks that the verifying key
embedded in it equals `attest.vk`; it does not validate the rest of the proving key. Its output in
the recorded verification run
([`transcript.log`](../demo/output/pop-cli-verify-20261003T020242Z/transcript.log), path shortened):

```
keeping the existing Groth16 keys in <repository>/artifacts/keys
attest.pk matches attest.vk (loaded in 3.6s)
circuit_id: 36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c
```

### What the keys are

`artifacts/keys` holds the keys of the attestation circuit. All four files are versioned, with
their SHA-256 in [`SHA256SUMS`](../artifacts/keys/SHA256SUMS):

| file | what it is | used by |
|---|---|---|
| `attest.pk` (72,260,784 B) | the **proving key**: the public parameters needed to compute a Groth16 proof for this circuit (arkworks compressed serialization). It contains no secret | every voter: each `pop vote prepare` loads it and proves one attestation |
| `attest.vk` (776 B) | the verifying key; its `circuit_id`, a BLAKE2b-256 digest of the key (SPEC §2.3), is `36de50bc…211c` | `pop onchain build`, which applies it to `pop_attest` as a parameter; surveys, whose key 9 names its `circuit_id`; the tally, which re-derives the accepted verifier from it |
| `vk.json`, `vk.plutus.json` | the same key as hex points with its `circuit_id` and Plutus Data CBOR, and as Plutus Data in cardano-cli's detailed JSON | `onchain/scripts/apply_params.sh` and the encoding cross-checks |

Both keys come from one single-party setup with OS randomness, run on 2026-10-02
([`docs/measurements/pop-core.md`](measurements/pop-core.md)). Its secret randomness (the
trapdoor) was discarded, which no one else can verify. Whoever knows the trapdoor can attest any key
under any nullifier; and because `pop` loads the proving key without validating it, a maliciously
generated proving key could also break voters' anonymity
([DESIGN §6](DESIGN.md#6-security-analysis), "Trusted setup"). A deployment needs a multi-party
ceremony with a verifiable transcript. `pop setup` keeps existing keys, refuses when only one of the
two files exists, and runs a new setup only when both are missing; a new setup changes `circuit_id`
and every verifier hash quoted in this repository, so `demo/run-demo.sh` refuses to start without
both files.

`artifacts/vectors/` holds pop-core's test vectors (a real attestation, registry datum and
redeemers). Its `sample/` directory holds the sample issuer and holder of those vectors, including
`issuer.secret.json` and `holder.secret.json`: public test values, never to be used for anything
else.

## 4. Install the devnet (once)

```sh
devnet/install.sh    # idempotent: downloads only what is missing
```

It checks the platform and its prerequisites (Rosetta 2 on macOS, glibc ≥ 2.34 on Linux) and the
tools, installs the pinned npm package (Yaci DevKit 0.12.0-beta5), and downloads the missing
components into `devnet/.home` (git-ignored), in their builds for the platform: cardano-node 11.0.1,
Ogmios 7.0.0, Kupo 2.12.0, Yaci Store 2.0.1 and Yano 0.1.0-pre6. The ports,
protocol parameters (5-minute epochs; `govActionLifetime` 6 epochs, as on mainnet) and the lifecycle
scripts `start.sh`, `stop.sh`, `status.sh`, `reset.sh` and `topup.sh` are in
[`devnet/README.md`](../devnet/README.md).

The devnet scripts reach `devnet/.home` through the short symlink `/tmp/pop-ydk`, because macOS
limits socket paths to 104 bytes (Linux to 108;
[`devnet/README.md`](../devnet/README.md#socket-path-limit)). If that link belongs to another checkout
of this repository (its `install.sh` or `start.sh` created it since the last reboot), `install.sh`
(after installing the npm package), `start.sh` and the demo stop with an error that names it. Then
either stop that checkout's devnet (its `devnet/stop.sh`) and remove the link (`rm /tmp/pop-ydk`),
or run `export POP_YDK_LINK=/tmp/pop-ydk-2` (any short path) in every shell that runs the devnet
scripts, the demo or `pop` (which then also needs `source devnet/env.sh`). Only one devnet can run
on a machine at a time, since its ports are fixed.

## 5. Run the demo

```sh
demo/run-demo.sh    # 319–324 s in the five SPEC v1.2 runs; starts a fresh devnet and leaves it stopped
```

It stops this checkout's devnet if one is running; stop any other checkout's devnet first (with its
`devnet/stop.sh`). The longest phase is usually the wait for the epoch boundary at which the DRep
stake distribution includes the two DReps (122–153 s in four of the five SPEC v1.2 runs); slower
steps before it shorten the wait, so the total varies little. If the voting phase would start within
20 minutes of UTC midnight, the script first waits for the next day, since an attestation is valid
only within its UTC day. The end of a successful run (from
[`demo/output/transcript.log`](../demo/output/transcript.log), run `run-20261003T101918Z`):

```
Stake-weighted DRep vote on the linked Info action (ledger; the node's DRep stake distribution):
    yes            295.616902 ADA
    no            8995.616550 ADA
    -> stake-weighted winner: No

CIP-179 v5 responses by role (no personhood dedup):
    DRep (0)      : {'Yes': 1, 'No': 1, 'Abstain': 0}
    Keyholder (4) : {'Yes': 4, 'No': 4, 'Abstain': 0}

Personhood, one person one vote (SPEC §8):
    persons (distinct nullifiers): 5
    counted responses           : 5
    Q0 results                  : {'Yes': 3, 'No': 2, 'Abstain': 0}
    -> person-weighted winner: Yes

Sybil (no attestation): CIP-179-counted=True, personhood verdict='not_attested'
Keyholder responses whose key's attestation was superseded (double votes): 2
[…]
OK: person-weighted result (Yes 3 / No 2) DIFFERS from the stake-weighted result (winner No: no 8995.616550 vs yes 295.616902 ADA, node distribution, Yaci Store agrees); Sybil excluded; double votes counted once; regression transactions handled; report_version 3 with the SPEC §6.1 registry-entry rule, listed entries pass it; issuer keys of small order refused by issuer_registry.
[…]
## DONE in 323s
```

## Outputs

| path | contents |
|---|---|
| `demo/output/report.md`, `report.html` | the tally report: survey and status, CIP-179 results per role, the personhood tally (per issuer, results, attestation audit), the stake-weighted DRep votes, excluded responses, a per-response audit, ignored transactions, the rules applied |
| `demo/output/report.json` | the same report as data (`report_version` 3) |
| `demo/output/transcript.log` | every step's command with its output, exit status, duration and load average |
| `demo/output/costs.tsv` | fee, size and execution units of every signed transaction `pop` wrote (not the transactions built with `cardano-cli`: the Sybil's, the regression transactions and the small-order Registers) |
| `demo/output/run-<UTC>/` | the archive of one run: `transcript.log`, `steps.tsv` (label, expected outcome, exit status, seconds, command), `costs.tsv`, `report/` (the tally's inputs and outputs), `sybil/`, `regress/`, `small-order/` |
| `demo/state/`, `deploy/` | the wallets, keys, credentials and transactions of the last run, and the compiled and deployed scripts (both git-ignored; `demo/state/` holds secret keys) |

`demo/output/` holds eleven recorded demo runs and an earlier verification run of `pop`
(`pop-cli-verify-20261003T020242Z/`); the five demo runs under SPEC v1.2 are
`run-20261003T072736Z`, `073841Z`, `091424Z`, `091956Z` and `101918Z`. A new run overwrites
`demo/output/report.{md,html,json}`, `transcript.log` and `costs.tsv`, and adds a `run-<UTC>/`
directory; `git checkout -- demo/output` restores the recorded files, and deleting the new
`demo/output/run-<UTC>/` directory removes the rest of the run.

## Docker

The [`Dockerfile`](../Dockerfile) builds a `linux/amd64` image (Ubuntu 24.04) for the platforms
without a native devnet, and as a convenience on any other: the tools of
[Tools on Linux x86_64](#tools-on-linux-x86_64) (with Aiken built from source, which also runs
under Rosetta), the zkbk fork at the tested commit, this repository with `pop` built and the
on-chain tests run, and the installed devnet. By default the image serves the web UI:

```sh
docker build --platform linux/amd64 -t cardano-pop .
docker run --rm -it --platform linux/amd64 -p 127.0.0.1:8765:8765 cardano-pop
# then open http://127.0.0.1:8765/ ; Ctrl-C stops the container, and with it the devnet
```

`demo` runs `demo/run-demo.sh` and copies its outputs to a directory mounted at `/out`:

```sh
mkdir -p demo-out
docker run --rm --platform linux/amd64 -v "$PWD/demo-out:/out" cardano-pop demo
```

`demo-out/` then holds the run's `run-<UTC>/` directory (transcript, step times, the tally's
inputs and outputs) and the latest `report.{md,html,json}`, `transcript.log` and `costs.tsv`. The
image's user is `ubuntu` (uid 1000), which must be able to write to the mounted directory; if it
cannot, run the container with `--name pop-demo` instead of `--rm`, then
`docker cp pop-demo:/home/ubuntu/cardano-pop/demo/output demo-out` and `docker rm pop-demo`.
`docker run --rm -it --platform linux/amd64 cardano-pop bash` opens a shell in the repository.

* Inside the container the UI listens on all interfaces (`POP_UI_BIND=0.0.0.0`; Docker forwards a
  published port to the container's network interface), so publish it on the host's loopback only,
  as above: the UI has no authentication. It accepts only the `Host` headers `127.0.0.1:8765` and
  `localhost:8765`; for another port, set it on both sides
  (`-e POP_UI_PORT=9000 -p 127.0.0.1:9000:9000`).
* Everything lives in the container: `--rm` discards the chain, `demo/ui/state/` and the demo's
  outputs (apart from what was copied to `/out`).
* The devnet is installed into the image when it is built (its last layer): 894 MB of the image's
  1,570 MB, compressed (2.8 GB of 4.6 GB on disk). Installing it when a container starts would keep
  the image near 0.68 GB compressed (1.8 GB on disk), but every container started without a
  volume would download about 0.88 GB again (747 MB of component archives, 134 MB of npm
  packages) and wait 64–102 s (what `devnet/install.sh` took in the Linux test containers), it
  would need the network at run time,
  and keeping the install would take volumes for `devnet/.home` and `devnet/node_modules` in every
  `docker run`. For a demo image, starting at once and offline is worth the size.
* Measured with Docker Desktop 29.8.1 on the Apple M4 (its Linux VM: 10 CPUs, 7.7 GB of memory),
  where the image runs under Rosetta emulation: the build took 805 s (418 s of it compiling Aiken,
  while another container ran the web UI); `demo` took 327 s for the same 125 steps as the native
  runs (319–324 s), with 11.4–13.6 s per `vote prepare` (natively 5.9–13.4 s); the totals are
  close because the wait for the epoch boundary absorbs slower steps. In the web UI, *Prepare
  scenario* took 103 s, a vote 17–27 s, and the wait for the stake snapshot with the tally 115 s.
  The demo's container used about 1.5 GB of memory.
* On an x86_64 host (Intel macOS, Windows, Linux) Docker runs the image without emulation; that was
  not tested. On Linux arm64, Docker needs QEMU's user-mode emulation registered for amd64 (see
  Docker's documentation on multi-platform images); also untested. There `devnet/procs.py` must
  recognize the devnet's processes behind the emulator in `ps`; it does so for the command-line
  format the kernel documents, which is unit-tested but was not observed with QEMU. QEMU may well be
  much slower than Rosetta: in the one comparison made, `aiken check` took 39 s with Aiken's release
  binary under QEMU 7.2 and 3 s with the source build under Rosetta (two builds of v1.1.24, since
  the release binary does not run under Rosetta).

## Web UI for live demos

[`demo/ui/`](../demo/ui/README.md) is a local web app with one screen per actor (issuer, voter,
relayer, governance, results, attacks). Each button runs the commands `run-demo.sh` runs, one step
at a time, and shows them with their output; the UI keeps its own state in `demo/ui/state/`.
Screenshots: [`docs/screenshots/ui/`](screenshots/ui).

```sh
python3 demo/ui/server.py    # http://127.0.0.1:8765 (POP_UI_PORT changes the port)
```

The server listens on 127.0.0.1 by default (`POP_UI_BIND` changes the address; the Docker image sets
it to `0.0.0.0` inside the container). To show a demo that runs on a remote Linux machine, forward
the port over SSH, `ssh -L 8765:127.0.0.1:8765 user@host`, and open http://127.0.0.1:8765/ locally
([`demo/ui/README.md`](../demo/ui/README.md#on-another-machine-or-in-docker)).

## Re-running a recorded tally offline

```sh
target/release/pop tally --offline demo/output/run-20261003T101918Z/report
# reproduced: …/report.json (status Provisional; equal as a value and byte for byte)
```

This recomputes the CIP-179 and personhood parts of the report from the saved chain inputs
(`chain-txs.json`, `ledger-view.json`) and compares the result with `report.json`, without a devnet.
The stake-weighted section (`ledger.json`) needs the node and is not recomputed. A run reproduces
only with a `pop` that writes its `report_version`: the five SPEC v1.2 runs reproduce, the older
ones are refused with the reason. With Aiken installed,
`python3 demo/lib/small_order_replay.py demo/output/run-20261003T101918Z` replays the refused
small-order Register transactions in the same way.

## Using `pop` directly

`devnet/start.sh` starts a fresh devnet, `source devnet/env.sh` exports its client variables, and
`devnet/stop.sh` stops it. Sourcing `env.sh` is optional with the default link `/tmp/pop-ydk`, since
`pop` falls back to the devnet defaults, including the socket
`/tmp/pop-ydk/local-clusters/default/node/node.sock`; it is required when `POP_YDK_LINK` is set.
[`crates/pop-cli/README.md`](../crates/pop-cli/README.md) gives a complete run command by command, the
reference of every command and file format, and what the tally reads and checks. By default `pop`
uses `demo/state/` (`--state` or `POP_STATE` selects another directory) and
`deploy/deployment.json`, which records the chain it was deployed on. After a demo run,
`demo/state/` still holds the demo's wallets and holders, so that command list stops at
`pop wallet new funder` ("wallet funder already exists"): delete `demo/state/` first (each demo run
recreates it), or set `POP_STATE` to an empty directory and use it in place of `demo/state/` in the
list's paths.

`pop` finds this repository through the path it was built in (`POP_REPO` overrides it), and cargo
does not rebuild when a checkout is moved or renamed. After moving one, run
`cargo clean --release -p pop-core -p cip179 -p pop-cli` before building and testing again, and
remove the devnet link (`rm /tmp/pop-ydk`), which still points to the old path; the next
`devnet/start.sh` recreates it.
