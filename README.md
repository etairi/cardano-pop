# One person, one vote for Cardano governance (PoC)

A proof of concept at technology readiness level 3 (TRL3, an experimental proof of concept) for the
IOG research memo *Proof of Personhood for Cardano Governance* (v0.2, 15 Jul 2026): a
**personhood-weighted** governance signal that runs **alongside** the stake-weighted DRep vote on an
Info action, with no ledger change. Persons answer a CIP-179 (version 5) survey with a
zero-knowledge proof of personhood, built on the proof-of-personhood framework of [CGLMPS26]
(ePrint 2026/333) as implemented by the zkbk library, that is **verified on-chain by a Plutus V3
script**; the tally counts at most one response per nullifier. That is one response per person, not
linkable to the person, under the assumptions of [`docs/DESIGN.md` §6](docs/DESIGN.md#6-security-analysis):
an honest Groth16 setup (this PoC's is single-party) and Groth16's knowledge soundness, which
[Gro16] proves against adversaries restricted to generic bilinear-group operations; honest issuers
that jointly certify at most one PRF key per person (Sybil model 0); and DDH with `H` modelled as a
random oracle. Unlinkability is argued, not demonstrated.

The only change to CIP-179's wire format is one optional survey-definition key, so `spec_version`
stays 5; the amendment ([`CIP-0179-updated.md`](CIP-0179-updated.md)) also adds the personhood tally
rules and rules on tally inputs for every tool. Everything runs on a local Conway devnet (protocol
version 11, as on mainnet). One script, [`demo/run-demo.sh`](demo/run-demo.sh), runs the whole
protocol in about 5.4 minutes and checks its own outcome. This is a research prototype, not for
production ([assumptions and limitations](#security-assumptions-and-limitations)).

**Contents:** [Result](#result-of-the-demo) · [How it works](#how-it-works) ·
[What the demo runs](#what-the-demo-runs) · [Running it](#running-it) ·
[Measured results](#measured-results) · [Assumptions and limitations](#security-assumptions-and-limitations) ·
[Open questions](#open-questions-and-next-steps) · [Layout](#repository-layout) ·
[Documents](#documents) · [License](#license) · [References](#references)

## Result of the demo

The demo's survey asks "Should Cardano fund a personhood pilot?" (Yes, No, Abstain) and is linked
from an Info action. Two DReps vote on the action in the ledger; five adults with personhood
credentials answer the survey through a relayer. The two signals disagree, which is the point of the
demonstrator. From the last recorded run, `run-20261003T101918Z`
([`demo/output/report.md`](demo/output/report.md)):

| tally | Yes | No | outcome |
|---|---:|---:|---|
| stake-weighted DRep vote on the Info action (ledger; the node's DRep stake distribution, epoch 4) | 295.616902 ADA, 3.2 % (DRep Minnow) | 8,995.616550 ADA, 96.8 % (DRep Whale) | **No** |
| one person, one vote (personhood tally, SPEC §8): 5 persons, 5 counted responses | 3 (60.0 %) | 2 (40.0 %) | **Yes** |
| for comparison: CIP-179 v5 Keyholder responses without the personhood rule (8 keys) | 4 | 4 | tie |

Counted: Alice No (she changed her Yes), Bob Yes (his second key), Carol Yes, Dave Yes, Erin No (her
second key). Excluded or refused:

* **the Sybil:** `sybil1` answers Yes as a plain Keyholder, without an attestation; CIP-179 v5 counts
  it, the personhood tally does not ("not attested");
* **the double votes:** Bob and Erin each attest a second key with the same credential. Both keys
  get the same nullifier, so only the latest key's response counts ("attestation superseded");
* **the duplicate identity:** the issuer refuses Mallory a credential under Alice's national id with
  another PRF key;
* **the underage applicant:** Frank (born 2012-01-01) holds a credential, but `pop vote prepare`
  refuses before proving, since he is not adult on the voting day;
* **the forged attestations:** Carol's attestation with a different required signer, or with its
  nullifier plus `q`, is rejected by `pop_attest` when the relayer builds the transaction; nothing is
  submitted;
* **the issuer keys of small order:** Register transactions for the identity `(0, 1)` and for
  `(0, q − 1)`, of order 2, are refused by the deployed `issuer_registry` when `cardano-cli` builds
  them; a control with a key of prime order passes. Under either key anyone could forge credentials
  ([below](#security-assumptions-and-limitations));
* **the regression transactions:** a phase-2-invalid transaction carrying two attestations is
  ignored, so Dave's Yes keeps counting; an attestation-shaped redeemer on a second,
  always-succeeding script withdrawal is not taken for an attestation, while Erin's honest one in the
  same transaction counts.

Both tallies are **provisional**: taken in epoch 4, while the survey and the Info action run to
`end_epoch` 9. A final report needs a tally from epoch 10 on (25–30 more minutes on the devnet),
which the demo does not wait for; a *Final* report was produced once, in an earlier verification run
of `pop` under SPEC v1.1 ([`report-s`](demo/output/pop-cli-verify-20261003T020242Z/report-s/report.md)).

## How it works

### Architecture

```
            issuance (off-chain)                         chain (Conway, PV11)
 ┌─────────┐ P_U, π_PRF, π_pk   ┌──────────┐   register   ┌──────────────────────────────┐
 │ holder  │ ─────────────────▶ │  issuer  │ ───────────▶ │ issuer_registry: NFT + datum │
 │ K, sk_U │ ◀───────────────── │ isk, PAV │  + H(ipk)    │  (ipk, H(ipk) checked from   │
 └────┬────┘     PHC (signed)   └──────────┘    hint      │   hints, admin, info=auth)   │
      │ per survey: fresh key kh, Groth16 proof           └──────────────┬───────────────┘
      ▼                                                                  │ reference input
 ┌─────────┐  proof package     ┌──────────┐  vote tx     ┌─────────────▼────────────────┐
 │  voter  │ ─────────────────▶ │ relayer  │ ───────────▶ │ pop_attest (withdraw-zero):  │
 │ signs kh│ ◀── co-sign body ─ │ pays fee │              │  H(ctx) from hints, Groth16, │
 └─────────┘                    └──────────┘              │  kh ∈ required_signers       │
                                                          ├──────────────────────────────┤
                                                          │ label 17: CIP-179 Keyholder  │
                                                          │ response by [0, kh]          │
                                                          └──────────────┬───────────────┘
                                                      Ogmios chain-sync + Yaci Store CBOR
                                                                         ▼
                                                          ┌──────────────────────────────┐
                                                          │ tally: CIP-179 v5 + one key  │
                                                          │ per nullifier                │
                                                          └──────────────────────────────┘
```

Off-chain there are three Rust crates: `pop-core` (the cryptography, on zkbk's `fp-snark`),
`cip179` (the CIP-179 v5 codec, validation and tally, with the personhood rule) and `pop-cli` (the
`pop` tool, which builds every transaction with `cardano-cli` and reads the chain through Ogmios and
Yaci Store). On-chain there are two Aiken validators (`onchain/`). The devnet is Yaci DevKit,
run natively without Docker on macOS arm64 and Linux x86_64; other platforms run everything in a
[Docker image](#docker). Details: [DESIGN §2–3](docs/DESIGN.md#2-architecture).

### Flow

1. **Issuer registry.** The issuer mints a one-shot NFT into `issuer_registry`, with an inline datum
   holding its Jubjub key `ipk`, the PRF base `H(ipk)`, an admin key hash and its signature
   authorizing the entry.
2. **Issuance (off-chain).** The holder draws a PRF key `K` and a holder Schnorr key, and sends the
   issuer `P_U = [K]·H(ipk)` with proofs of knowledge of both (π_PRF, π_pk). The issuer's applicant
   check (the PAV oracle; here a mock that admits each national id once) certifies at most one PRF
   key per identifier: the same `P_U` again is a renewal, another `P_U` for a known identifier is
   refused. The issuer then signs a personhood credential (PHC) whose attributes include the holder
   key, the pseudonym `k_U = x(P_U)`, `adult_since` and `expiry`.
3. **Survey.** The owner publishes a CIP-179 v5 survey (metadata label 17) with eligible roles DRep
   (0) and Keyholder (4) and the optional key 9,
   `personhood_policy = [pop_attest hash, circuit_id, [registry entries …], sybil_model = 0]`. A
   proposer submits an Info action whose CIP-108 anchor links the survey; the survey's `end_epoch` is
   the action's expiry epoch.
4. **Attestation and vote.** The voter makes a fresh payment key `kh` for the survey and proves with
   Groth16 that it holds a credential signed under the issuer key of a registry entry, that it is
   adult and the credential unexpired on `today`, and that it signed "my voting key for this survey
   is `kh`". The proof exposes the nullifier `N = x([K]·H(ctx))`, where `ctx` is the survey
   reference, so all keys attested for one survey with credentials for the same PRF key `K` share
   one nullifier (one per person under Sybil model 0). A relayer builds the transaction: a
   withdrawal from `pop_attest`'s reward account with the attestation as redeemer, the registry
   entry as a reference input, the CIP-179 Keyholder response by `[0, kh]` in label 17, `kh` as a
   required signer, and validity inside the UTC day `today`, for at most 600 slots. The voter checks
   the body and co-signs as `kh`; the relayer pays and submits, so the voter's funded wallet never
   appears.
5. **Changing a vote.** A new response signed by the same `kh`, relayed the same way, without a new
   proof.
6. **Tally.** `pop tally` takes transaction order and validity from Ogmios chain-sync, and the
   label-17 bytes from Yaci Store, used only if the auxiliary data rebuilt from them hashes to the
   transaction's auxiliary-data hash. After the CIP-179 v5 rules it applies the personhood rule,
   only for a survey whose key 9 names the accepted deployment (the published `pop_attest` applied
   to the repository's verifying key and registry): among the attestations that name a registry
   entry the survey lists, the latest per nullifier binds its key, and each bound key's latest
   response counts once. The stake-weighted DRep result is reported beside it, never merged with it.

### Mapping onto the paper and zkbk

A vote is the paper's VRC issuance in a context ([CGLMPS26] Fig. 3): the context is the survey
reference, the context key is the nullifier, the statement is "my voting key for this survey is
`kh`", the vouch is the holder's Schnorr signature on it, the predicate is "adult and unexpired on
`today`", and `NIZK_VRC` is Groth16 over BLS12-381. The circuit is the ShowVRC test circuit of the
zkbk fork (`fp-snark/tests/common/show_vrc.rs`, the fork's BLS12-381 version of the flow of
upstream's `first_person_test_app6.rs`) with the changes of
[SPEC §1.2](docs/SPEC.md#12-changes-relative-to-the-zkbk-forks-showvrc-circuit-fp-snarktestscommonshow_vrcrs):
`H(ctx)` is a public input, so one verifying key serves every survey; the hash to Jubjub uses two
BLAKE2b-256 calls instead of BLAKE2b-512, so that a script can check it from hints (Plutus has
neither BLAKE2b-512 nor Jubjub arithmetic); the predicates compare day numbers with a public `today`;
the statement is a digest of `(survey_ref, kh)`; the circuit opens four attributes instead of five;
and its keys come from a setup with OS randomness instead of ShowVRC's fixed-seed `circuit_setup()`.
The hint checks matter for soundness: with another base, one credential would yield several
nullifiers (shown with real proofs during review). The circuit has 256,611 constraints (ShowVRC:
277,730). Upstream zkbk's `fp-snark` uses BLS12-377 and BW6-761, for which Plutus has no builtins;
the fork adds BLS12-381 configurations next to them (with Jubjub as the curve inside the circuit),
because Plutus has pairing builtins for BLS12-381 only. The PoC uses only BLS12-381.
[DESIGN §3.1](docs/DESIGN.md#31-mapping-onto-the-paper-and-zkbk) also explains why the paper's
Groth–Sahai path was not used on-chain.

### Why CIP-179 needs no new role

The memo's initial evaluation expected a new role, a new authentication mechanism (mechanism A
cannot prove a Plutus-script credential, mechanism B works only through governance votes) and the
anchoring of accepted issuers in the survey. Separating the credential from personhood removes the
first two: the response credential stays CIP-179 mechanism A (the fresh key `kh` signs the
transaction), and personhood becomes an *eligibility attestation* for `kh`, verified by a Plutus
script. CIP-179 already says that Keyholder eligibility beyond key control "is enforced off-chain",
and leaves weighting and aggregation to downstream tools; "at most one counted response per
nullifier" restricts which Keyholder responses count and weights none. The only wire addition is
the optional key 9, and CIP-179's versioning rule makes optional keys backward-compatible, so
`spec_version` stays 5. No third-party CIP-179 tool was tested with a key-9 survey; one that ignores
key 9 shows raw Keyholder counts. See
[DESIGN §4](docs/DESIGN.md#4-why-no-new-cip-179-role-or-credential-mechanism) and the amendment,
[`CIP-0179-updated.md`](CIP-0179-updated.md) ([rendered](CIP-0179-updated.html) with its blue
markup).

### On-chain components

Two Plutus V3 validators written in Aiken v1.1.24
([SPEC §6](docs/SPEC.md#6-on-chain-plutus-v3-aiken-v1124-stdlib-v400),
[`onchain/README.md`](onchain/README.md)):

* **`issuer_registry`** (mint and spend, unparameterized): one UTxO per issuer entry, holding a
  one-shot NFT and an inline datum `(ipk, H(ipk), revocation_root, admin, info)`. *Register* checks
  that the seed UTxO is spent and exactly one NFT named after it is minted; that the NFT is locked,
  with no other token of the registry policy and no reference script, at an address whose payment
  credential is the registry script; that the datum's integers are in `[0, q)` and its 28-byte
  `admin` signs; that `ipk` is on Jubjub and not of small order; and that `H(ipk)` is what the
  redeemer's hint verifies to. *Update* keeps `ipk`, `H(ipk)` and `admin`; *Close* burns the NFT;
  both need `admin`.
* **`pop_attest`** (withdraw and publish; parameters: the registry's policy id and the verifying
  key), run through a withdrawal from its reward account (the withdraw-zero pattern). For each
  attestation in the redeemer it checks that a reference input holds the named registry NFT and its
  datum; the field lengths and ranges (the nullifier and the datum's integers below `q`, `today`
  below 2³²); that `voter` (the key `kh`) signs the transaction; that the validity interval lies in
  the UTC day `today`; that `H(ctx)` verifies from the hints; and the Groth16 equation over the 8
  public inputs (`ipk.x`, the statement digest of `(survey_ref, kh)`, the nullifier, `H(ipk)`,
  `H(ctx)`, `today`), with the BLS12-381 builtins of CIP-0381. Its publish handler accepts only the
  registration of its reward account, so nobody can unregister the verifier.

### The Groth16 keys

`artifacts/keys` holds the keys of the attestation circuit. All four files are versioned, with
their SHA-256 in [`SHA256SUMS`](artifacts/keys/SHA256SUMS):

| file | what it is | used by |
|---|---|---|
| `attest.pk` (72,260,784 B) | the **proving key**: the public parameters needed to compute a Groth16 proof for this circuit (arkworks compressed serialization). It contains no secret | every voter: each `pop vote prepare` loads it and proves one attestation |
| `attest.vk` (776 B) | the verifying key; its `circuit_id`, a BLAKE2b-256 digest of the key (SPEC §2.3), is `36de50bc…211c` | `pop onchain build`, which applies it to `pop_attest` as a parameter; surveys, whose key 9 names its `circuit_id`; the tally, which re-derives the accepted verifier from it |
| `vk.json`, `vk.plutus.json` | the same key as hex points with its `circuit_id` and Plutus Data CBOR, and as Plutus Data in cardano-cli's detailed JSON | `onchain/scripts/apply_params.sh` and the encoding cross-checks |

Both keys come from one single-party setup with OS randomness, run on 2026-10-02
([`docs/measurements/pop-core.md`](docs/measurements/pop-core.md)). Its secret randomness (the
trapdoor) was discarded, which no one else can verify. Whoever knows the trapdoor can attest any key
under any nullifier; and because `pop` loads the proving key without validating it, a maliciously
generated proving key could also break voters' anonymity
([DESIGN §6](docs/DESIGN.md#6-security-analysis), "Trusted setup"). A deployment needs a multi-party
ceremony with a verifiable transcript. `pop setup` keeps existing keys, refuses when only one of the
two files exists, and runs a new setup only when both are missing; a new setup changes `circuit_id`
and every verifier hash quoted in this repository, so `demo/run-demo.sh` refuses to start without
both files.

`artifacts/vectors/` holds pop-core's test vectors (a real attestation, registry datum and
redeemers). Its `sample/` directory holds the sample issuer and holder of those vectors, including
`issuer.secret.json` and `holder.secret.json`: public test values, never to be used for anything
else.

## What the demo runs

[`demo/run-demo.sh`](demo/run-demo.sh) runs the protocol of [`docs/SPEC.md`](docs/SPEC.md) (v1.2) on
a fresh devnet with the `pop` tool; for the clients that misbehave on purpose, which `pop` refuses to
be, it uses `demo/lib/adversary.py` and plain `cardano-cli`.

| actor | role |
|---|---|
| `mock-nid`, "Mock National ID Authority" | the issuer: a zkbk Schnorr/Jubjub key, a mock applicant check, one registry entry |
| Alice, Bob, Carol, Dave, Erin | adults with national ids `NID-001` … `NID-005`; they vote |
| Frank | born 2012-01-01 (`NID-006`): gets a credential, cannot attest |
| Mallory | asks for a second credential under Alice's `NID-001`, with a fresh `K` |
| Whale, Minnow | DReps with 9,000 and 300 ADA, each delegated to itself |
| owner, proposer, relayer | create the survey, propose the Info action, pay for the persons' votes |
| `sybil1`, `squatter`, `tester` | a Keyholder without personhood; the adversary registering small-order issuer keys; the wallet of regression 1 |

The script's sections:

0. **Fresh devnet, keys, scripts.** Stops this checkout's devnet if it runs and starts a fresh chain;
   `cargo build --release -p pop-cli`; `pop setup` (keeps the committed keys); `pop onchain build`
   (compiles a copy of `onchain/`, refuses scripts that differ from the published blueprint
   `onchain/plutus.json`, checks every hash with `cardano-cli`); `pop deploy` (publishes both scripts
   as reference scripts and registers `pop_attest`'s reward account).
1. **The issuer** registers its entry. The adversary `squatter` then builds, with `cardano-cli`
   (pop-core refuses such keys), Register transactions for the issuer keys `(0, 1)` and
   `(0, q − 1)`, correct in every other respect; `cardano-cli conway transaction build` refuses both,
   and the control, built the same way with a key of prime order, passes and is not submitted.
   `demo/lib/small_order_replay.py` replays the two refused script contexts offline: the deployed
   registry fails on both, and the same script without its small-order line accepts both.
2. **Credentials.** Six holders receive credentials (off-chain); Mallory's request is refused.
3. **DReps.** Whale and Minnow register and delegate to themselves.
4. **Survey and Info action.** The owner creates the survey
   [`demo/fixtures/pilot-survey.json`](demo/fixtures/pilot-survey.json) (one single-choice question,
   roles DRep and Keyholder, key 9 naming the issuer's entry); the proposer submits an Info action
   whose anchor links it, in the same epoch (the pair is tried up to three times).
5. **DRep votes.** Whale votes No and Minnow Yes on the Info action, each answering the survey as a
   DRep in the same transaction.
6. **Person votes,** each through `pop vote prepare`, `relay build`, `vote cosign`, `relay submit`:
   * Alice Yes, Bob No, Carol Yes, Dave Yes, Erin No; Frank's `vote prepare` is refused;
   * Alice changes her vote to No with her existing key, without a new proof;
   * Bob votes Yes with a second key and a second attestation (the same nullifier);
   * `sybil1` answers Yes with a plain CIP-179 transaction built with `cardano-cli`;
   * **regression 1:** a valid transaction with two script withdrawals: `pop_attest`'s, carrying
     Erin's honest attestation for a second key (No again), and an always-succeeding script's,
     carrying an attestation-shaped entry for the Sybil's key. That script's reward account sorts
     before `pop_attest`'s in the ledger's order but after it as a bech32 string, so only a tally that
     follows the ledger's order attributes the redeemers correctly;
   * **regression 2:** Dave proves a second key (No); the relayer's transaction carries it next to
     Carol's attestation, whose key does not sign, so `pop_attest` fails. Submitted with
     `is_valid = false`, the transaction is included and its collateral taken;
   * two forgeries reusing Carol's package are refused at build.
7. **Tally.** Waits for the epoch boundary at which the node's DRep stake distribution, and Yaci
   Store's, include both delegations; runs `pop tally`, reproduces the report byte for byte with
   `pop tally --offline`, and runs the self-check `demo/lib/check_report.py`.
8. **Report** copied to `demo/output/`, with the cost of each attested vote.
9. **Devnet stopped,** also on failure (an exit trap).

The six expected refusals. Each must fail with its own message, so that a crash or a broken argument
list does not pass for the refusal:

| step | refused | by |
|---|---|---|
| `small_order.identity.build`, `small_order.order2.build` | Register of an issuer key of small order | `issuer_registry`'s minting purpose, evaluated by `cardano-cli conway transaction build` |
| `issuer.issue.mallory` | a second PRF key for `NID-001` | the issuer's PAV oracle (`pop issuer issue`) |
| `vote.prepare.frank` | an attestation by a holder who is not adult on the voting day | `pop vote prepare`, before proving (the circuit would be unsatisfiable) |
| `attack.wrong_signer` | Carol's attestation without her `kh` among the required signers | `pop_attest` (`voter ∈ required_signers`), at build |
| `attack.tampered_nullifier` | Carol's attestation with nullifier + `q` | `pop_attest` (range check `0 ≤ nullifier < q`), at build |

The self-check fails the run unless the personhood tally is exactly Yes 3 / No 2 over 5 persons, as
[above](#result-of-the-demo), and the stake-weighted totals, taken from the node's DRep stake
distribution with both DReps in it and confirmed by Yaci Store, are both positive with No winning
strictly, so that the two outcomes differ (the ADA amounts and the raw CIP-179 counts in the table
above are reported, not checked); the Sybil is excluded and each double vote counted once; both
regression transactions are handled as SPEC §8 requires; every label-17 value matches its
transaction's auxiliary-data hash; the report states and passes the SPEC v1.2 registry-entry rule;
and both small-order Registers were refused while the control passed. Together with the expected
refusals and the replay step, every run thus checks the personhood tally, the stake-weighted
outcome, and each exclusion and refusal listed above. The last run took 323 s for 125 steps, with 6
expected refusals and 0 unexpected results. Details: [`demo/README.md`](demo/README.md).

## Running it

### Requirements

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
([`devnet/README.md`](devnet/README.md#requirements)).

### Tools on Linux x86_64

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

### 1. Clone this repository and zkbk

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

### 2. Build and test

Neither step needs the devnet:

```sh
cargo test --release --workspace           # 265 tests: pop-core, cip179, pop-cli
(cd onchain && ~/.aiken/bin/aiken check)    # 307 tests of the on-chain code
```

### 3. Check the Groth16 keys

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
([`transcript.log`](demo/output/pop-cli-verify-20261003T020242Z/transcript.log), path shortened):

```
keeping the existing Groth16 keys in <repository>/artifacts/keys
attest.pk matches attest.vk (loaded in 3.6s)
circuit_id: 36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c
```

### 4. Install the devnet (once)

```sh
devnet/install.sh    # idempotent: downloads only what is missing
```

It checks the platform and its prerequisites (Rosetta 2 on macOS, glibc ≥ 2.34 on Linux) and the
tools, installs the pinned npm package (Yaci DevKit 0.12.0-beta5), and downloads the missing
components into `devnet/.home` (git-ignored), in their builds for the platform: cardano-node 11.0.1,
Ogmios 7.0.0, Kupo 2.12.0, Yaci Store 2.0.1 and Yano 0.1.0-pre6. The ports,
protocol parameters (5-minute epochs; `govActionLifetime` 6 epochs, as on mainnet) and the lifecycle
scripts `start.sh`, `stop.sh`, `status.sh`, `reset.sh` and `topup.sh` are in
[`devnet/README.md`](devnet/README.md).

The devnet scripts reach `devnet/.home` through the short symlink `/tmp/pop-ydk`, because macOS
limits socket paths to 104 bytes (Linux to 108;
[`devnet/README.md`](devnet/README.md#socket-path-limit)). If that link belongs to another checkout
of this repository (its `install.sh` or `start.sh` created it since the last reboot), `install.sh`
(after installing the npm package), `start.sh` and the demo stop with an error that names it. Then
either stop that checkout's devnet (its `devnet/stop.sh`) and remove the link (`rm /tmp/pop-ydk`),
or run `export POP_YDK_LINK=/tmp/pop-ydk-2` (any short path) in every shell that runs the devnet
scripts, the demo or `pop` (which then also needs `source devnet/env.sh`). Only one devnet can run
on a machine at a time, since its ports are fixed.

### 5. Run the demo

```sh
demo/run-demo.sh    # 319–324 s in the five SPEC v1.2 runs; starts a fresh devnet and leaves it stopped
```

It stops this checkout's devnet if one is running; stop any other checkout's devnet first (with its
`devnet/stop.sh`). The longest phase is usually the wait for the epoch boundary at which the DRep
stake distribution includes the two DReps (122–153 s in four of the five SPEC v1.2 runs); slower
steps before it shorten the wait, so the total varies little. If the voting phase would start within
20 minutes of UTC midnight, the script first waits for the next day, since an attestation is valid
only within its UTC day. The end of a successful run (from
[`demo/output/transcript.log`](demo/output/transcript.log), run `run-20261003T101918Z`):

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

### Outputs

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

### Docker

The [`Dockerfile`](Dockerfile) builds a `linux/amd64` image (Ubuntu 24.04) for the platforms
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

### Web UI for live demos

[`demo/ui/`](demo/ui/README.md) is a local web app with one screen per actor (issuer, voter,
relayer, governance, results, attacks). Each button runs the commands `run-demo.sh` runs, one step
at a time, and shows them with their output; the UI keeps its own state in `demo/ui/state/`.
Screenshots: [`docs/screenshots/ui/`](docs/screenshots/ui).

```sh
python3 demo/ui/server.py    # http://127.0.0.1:8765 (POP_UI_PORT changes the port)
```

The server listens on 127.0.0.1 by default (`POP_UI_BIND` changes the address; the Docker image sets
it to `0.0.0.0` inside the container). To show a demo that runs on a remote Linux machine, forward
the port over SSH, `ssh -L 8765:127.0.0.1:8765 user@host`, and open http://127.0.0.1:8765/ locally
([`demo/ui/README.md`](demo/ui/README.md#on-another-machine-or-in-docker)).

### Re-running a recorded tally offline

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

### Using `pop` directly

`devnet/start.sh` starts a fresh devnet, `source devnet/env.sh` exports its client variables, and
`devnet/stop.sh` stops it. Sourcing `env.sh` is optional with the default link `/tmp/pop-ydk`, since
`pop` falls back to the devnet defaults, including the socket
`/tmp/pop-ydk/local-clusters/default/node/node.sock`; it is required when `POP_YDK_LINK` is set.
[`crates/pop-cli/README.md`](crates/pop-cli/README.md) gives a complete run command by command, the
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

## Measured results

| quantity | value | source |
|---|---|---|
| attestation circuit | 256,611 constraints, 8 public inputs, FFT domain 2¹⁸ (the zkbk fork's ShowVRC: 277,730 constraints) | [`pop-core.md`](docs/measurements/pop-core.md#circuit-size) |
| proving one attestation (10 cores) | median 1.73–1.79 s in five runs on 2026-10-02 (PDT); 2.46 s in a re-run on 2026-10-03 while another job used about two cores | [`pop-core.md`](docs/measurements/pop-core.md#groth16-timings-release-all-cores) |
| loading the proving key | 3.56–3.89 s in the same five runs (5.44 s in the re-run) | [`pop-core.md`](docs/measurements/pop-core.md#proving-key-loading) |
| `pop vote prepare` in the demo (key load, proof, package) | 5.9–13.4 s per vote in the five SPEC v1.2 runs, depending on the load | [`demo/README.md`](demo/README.md#timing) |
| sizes | proving key 72,260,784 B; verifying key 776 B (812 B as Plutus Data); proof 192 B; one attestation in the redeemer 665 B (CBOR, with a two-skip `H(ctx)` hint; about 35 B per skipped counter) | [`pop-core.md`](docs/measurements/pop-core.md#sizes) |
| `pop_attest`, one attestation | 3,067,433,913 CPU steps and 433,889 memory units: 30.7 % of the per-transaction CPU limit (10×10⁹) | [`COSTS.md` §1.1](onchain/COSTS.md#11-pop_attest-withdraw-real-key) |
| … per transaction and per attestation | 1,020,045,436 CPU per transaction + 2,047,388,477 per attestation at `H(ctx)` hint counter 2 (real key, from the measured rows); at counter 0, 2,028,290,173 per attestation (derived). In short ≈ 1.02×10⁹ + 2.03×10⁹, plus ≈ 9.6×10⁶ per skipped hash-to-curve counter | [`COSTS.md` §1.4](onchain/COSTS.md#14-derived-figures) |
| … on the devnet | 3,048,491,658–3,077,145,183 CPU per attested vote in the five SPEC v1.2 runs (`H(ctx)` counters 0–3) | [`demo/README.md`](demo/README.md#vote-transaction-cost-execution-units-of-the-submitted-transactions) |
| attestations per transaction | at most 4 (four cost 9,209,599,344 CPU, 92.1 % of the limit); a fifth never fits; about 8 per block | [`COSTS.md` §1.1, §1.4](onchain/COSTS.md#14-derived-figures) |
| `issuer_registry` Register | 121,434,526 CPU (`H(ipk)` counter 0) to 140,314,555 (counter 2), of which the small-order check adds 3,083,647 (3,035,647 in isolation); Update 62,360,232 | [`COSTS.md` §1.3](onchain/COSTS.md#13-issuer_registry-no-groth16-key) |
| devnet transactions | relayed attested vote 1,364–1,470 B, fee 540,887–551,039 lovelace (≈ 0.54–0.55 ADA); vote change 490 B, 185,785 lovelace; Register 1,183–1,219 B, 311,646–314,981 lovelace | [`demo/README.md`](demo/README.md#vote-transaction-cost-execution-units-of-the-submitted-transactions) |
| script fee of one attestation at mainnet prices | 246,198 lovelace (≈ 0.25 ADA) for the execution units; size and reference-script fees come on top | [`COSTS.md` §1.4](onchain/COSTS.md#14-derived-figures) |
| demo | 319–324 s end to end in the five SPEC v1.2 runs; the last: 323 s, 125 steps | [`demo/README.md`](demo/README.md#timing) |
| deployed scripts (SPEC v1.2) | `issuer_registry` `f5106ba82c81276365c9cb0cf3b51340257f3e8c3a83582b4346a911` (4,205 B); `pop_attest` applied to that registry and the verifying key `af3a15819488c84aabb4ba4f196c816d5a4e93d5ef14da539a795edb` (4,926 B; unapplied template `5fa529d311aad9c950a04560af26994ad89a910ff2c25e7a9f83e930`, 4,072 B); `circuit_id` `36de50bc8cd11a484790fcf85bdb70056ec61540da24c31b99461d118895211c` | [`onchain/README.md`](onchain/README.md#applying-the-parameters-registry_policy-then-vk), [`COSTS.md` §1.4](onchain/COSTS.md#14-derived-figures), [`report.md`](demo/output/report.md) |

The timings come from one machine, an Apple M4 (4 performance and 6 efficiency cores, 16 GB) under
macOS 27.0.1 with Rust 1.99.0, shared with other jobs; the sources record the load average of every
run. They are measurements at that load, not bounds: the re-run of 2026-10-03 was 37–42 % slower
than the earlier medians. Execution units are deterministic for a given script and argument; the
mainnet limits and prices are those of protocol version 11.0 ([`COSTS.md`](onchain/COSTS.md)).

## Security assumptions and limitations

From [DESIGN §6–7](docs/DESIGN.md#7-deviations-and-limitations); each is a reason why this is a
TRL3 prototype:

* **Single-party Groth16 setup.** Soundness and anonymity rest on whoever ran it
  ([the keys](#the-groth16-keys)); production needs a multi-party ceremony.
* **Mock issuer.** One issuer with a mock applicant check (one PRF key per mock national id). One
  response per person also assumes that issuers validate applicants honestly.
* **Cross-issuer Sybil resistance is an assumption.** Sybil model 0 assumes that the accepted
  issuers jointly certify at most one PRF key per person. A person with credentials for different
  `K` from two accepted issuers gets two nullifiers per survey; a shared uniqueness attribute or an
  oblivious PRF among issuers would be needed. The demo has one issuer; a tally with two is
  unit-tested only.
* **Revocation is not in the circuit.** It is designed (SPEC §4); v1 relies on credential expiry.
* **No receipt-freeness or coercion resistance.** A person can hand over or sell `K`, the holder key
  and the credential, which moves the vote without creating a second nullifier.
* **Unlinkability is argued, not demonstrated.** Nullifiers are DDH-PRF outputs, keys are fresh and
  a relayer pays the fee; IP-level and timing correlation are out of scope.
* **Personhood of DReps is not implemented.** Persons answer as Keyholders with a fresh key per
  survey; DReps vote and answer without an attestation, so the PoC can neither tell whether two
  DReps are one person nor weight DRep votes by personhood.
* **The Info-action CIPs were not evaluated.** The survey is linked through CIP-179's own
  `body.cip179` object in the Info action's CIP-108 anchor; how the personhood layer would attach to
  CIP-169, CIP-185 or the draft CIP-204 was not evaluated.
* **No wallet client.** Holder secrets are files managed by `pop`, and each vote loads the 72 MB
  proving key; wallet integration (CIP-30 partial signing for relayed votes) and proving on phones
  were not evaluated.
* **Local devnet only.** `pop` is devnet-oriented: plain HTTP to local services, test addresses,
  faucet funding.
* Also: registry entries are permissionless and `admin` is not bound to `ipk` (copycat entries give
  the same nullifiers, and the tally reports each entry's authorization); at most 4 attestations fit
  in a transaction, about 8 in a block.

**The soundness bug fixed in SPEC v1.2.** SPEC v1.1's `issuer_registry` accepted issuer keys of
small order; with `ipk_x = 0` the circuit's issuer key is the identity point, under which anyone can
make valid Schnorr signatures, so such an entry would have let anyone forge credentials for any
number of nullifiers. Found in review, it is fixed in v1.2: Register refuses all eight keys of small
order, a tally treats a listed entry that breaks this rule as an unaccepted deployment, and the demo
shows the deployed registry refusing both keys with `x = 0`
([SPEC §10](docs/SPEC.md#10-changes-since-v11)).

## Open questions and next steps

[DESIGN §1.1](docs/DESIGN.md#11-the-memos-open-questions) answers the memo's questions one by one.
Settled for this PoC: the uniqueness method (with a mock issuer), the minimum credential, an
authentication compatible with Plutus, issuer anchoring and on-chain feasibility. Answered within
the demo's scope: the venue and mechanism (a CIP-179 survey linked from an Info action; local devnet
only), the voting model (one person, one vote; no other weighting and no hybrid outcome) and the
participants (the demo roles). Open: cross-issuer Sybil resistance, tying a person to a DRep ID,
revocation in the circuit, a privacy model that is demonstrated rather than argued, and the relation
to the Info-action CIPs; legitimacy and adoption are, as the memo says, outside the primitive.
[DESIGN §7.1](docs/DESIGN.md#71-requirements-for-a-trl5-pilot) lists what a TRL5 pilot needs: a
multi-party setup ceremony; an audit of both validators and a published list of accepted
deployments; at least one real issuer with an applicant-validation process, durable
`identifier → P_U` records and key-rotation proofs, and, with several issuers, disjoint populations
or a cross-issuer uniqueness mechanism; revocation in the circuit (hence a new verifying key and
verifier); a holder wallet or app with local proving; a relayer service; a tally data source that
states transaction validity and serves raw auxiliary data; a public-testnet deployment; a decision
on DRep personhood and an outcome rule agreed with the pilot venue; and stakeholder validation with
that venue.

## Repository layout

| path | contents |
|---|---|
| `crates/pop-core` | the cryptographic core on zkbk's `fp-snark`: credential schema, issuance (π_PRF, π_pk, mock PAV with renewals), the attestation circuit, Groth16 setup, proving and verification, `hash_to_curve_b256` with on-chain hints, Plutus data encodings; `gen-vectors` |
| `crates/cip179` | the CIP-179 v5 codec, validation and tally, and the personhood eligibility rule |
| `crates/pop-cli` | the `pop` tool: keys and scripts, wallets, issuers, holders, surveys, governance, votes, relaying, tally |
| `onchain/` | the Aiken validators `issuer_registry` and `pop_attest`, their tests, the published blueprint `plutus.json`, Python reference implementations and cost measurements |
| `artifacts/keys` | the Groth16 keys and `SHA256SUMS` ([above](#the-groth16-keys)) |
| `artifacts/vectors` | pop-core's test vectors; `sample/` holds public test secrets, never to be used for anything else |
| `devnet/` | the devnet scripts (installed components in `devnet/.home`, git-ignored), the verification suite and its results (`VERIFIED.md`) |
| `demo/` | `run-demo.sh`, `lib/` (adversary, self-check, replay and cost tools), `fixtures/`, the recorded `output/` |
| `demo/ui/` | the web UI for live demos: `server.py` (Python standard library), `static/` (HTML, CSS, JavaScript), its README; its state in `demo/ui/state/` (git-ignored); screenshots in `docs/screenshots/ui/` |
| `docs/` | `DESIGN.md`, `SPEC.md`, `measurements/`, `cip179-extension-examples/` (the amendment's test vectors and tools), `references/CIP-0179-v5/` (the unmodified CIP-179 v5), `research-probe/` (the probe that preceded the PoC; not part of the build) |
| `CIP-0179-updated.md`, `.html` | CIP-179 with the proposed personhood amendment |

## Documents

| document | contents |
|---|---|
| [`docs/DESIGN.md`](docs/DESIGN.md) | the design: answers to the memo's questions, architecture, mapping onto the paper and zkbk, why no new CIP-179 role is needed, security analysis, measured costs, limitations, requirements for a TRL5 pilot |
| [`docs/SPEC.md`](docs/SPEC.md) | the normative protocol (v1.2): encodings, credential, circuit statement, validators, tally rules, changes since v1 |
| [`CIP-0179-updated.md`](CIP-0179-updated.md) ([HTML](CIP-0179-updated.html)) | the full CIP-179 text with the amendment in blue: definition key 9, the personhood tally rules, and tally-input rules for every tool |
| [`demo/README.md`](demo/README.md) | the demo in detail: scenario, expected output, the small-order evidence, vote costs, timings |
| [`onchain/README.md`](onchain/README.md), [`onchain/COSTS.md`](onchain/COSTS.md) | the validators, their tests and data formats; their measured execution units |
| [`crates/pop-cli/README.md`](crates/pop-cli/README.md) | the `pop` command reference |
| [`devnet/README.md`](devnet/README.md), [`devnet/VERIFIED.md`](devnet/VERIFIED.md) | the local Conway devnet and its verification |
| [`docs/measurements/pop-core.md`](docs/measurements/pop-core.md) | circuit size, prover timings, sizes |
| [`docs/cip179-extension-examples/`](docs/cip179-extension-examples) | the amendment's test vectors, the JSON schema of key 9, and the tools that check them |
| [`docs/references/CIP-0179-v5/`](docs/references/CIP-0179-v5) | the CIP-179 v5 sources the amendment is based on |
| [`docs/research-probe/README.md`](docs/research-probe/README.md) | the research probe whose figures some documents cite |

## License

Copyright 2026 Erkan Tairi. Licensed under the [Apache License, Version 2.0](LICENSE), the license
of zkbk, except:

* [`CIP-0179-updated.md`](CIP-0179-updated.md), [`CIP-0179-updated.html`](CIP-0179-updated.html) and
  [`docs/references/CIP-0179-v5/`](docs/references/CIP-0179-v5) derive from or copy CIP-179, which
  its authors license under [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/legalcode).
  These files keep that license. So do two smaller parts: the CBOR encoding of CIP-179's example
  vectors in `crates/cip179/tests/data/examples_cbor.json`, and the CIP-108 common JSON-LD context
  (cardano-foundation/CIPs, also CC-BY-4.0) that `crates/pop-cli/src/anchor.rs` embeds.

zkbk is a dependency, checked out separately at `../zkbk`. Code adapted from it says so where it
appears: `crates/pop-core/src/circuit.rs` adapts `ShowCircuit::generate_constraints`,
`generate_schnorr_verification_constraints`, `enforce_bytes_eq` and `encode_statement` from the
fork's `fp-snark/tests/common/show_vrc.rs` at commit `6b52cb5` (the fork's BLS12-381 version of the
flow of upstream's `fp-snark/tests/first_person_test_app6.rs`), and its header lists the changes;
`docs/research-probe/zkbk-probe/src/show_vrc.rs` is a verbatim copy of that file, and
`src/instrumented.rs` next to it follows its `generate_constraints` statement for statement
([`docs/research-probe/README.md`](docs/research-probe/README.md)).

## References

* **[CGLMPS26]** A. R. Choudhuri, S. Garg, K. Lee, H. Montgomery, G. V. Policharla, R. Sinha.
  *A Cryptographic Framework for Proof of Personhood.* Cryptology ePrint Archive, Paper 2026/333.
  <https://eprint.iacr.org/2026/333>
* **Memo.** F. Miller, R. Willis, P. Krogulski, D. Stanko, K.-E. Ølmheim, J. Diaz Vico. *Proof of
  Personhood for Cardano Governance*, IOG research memo (draft), v0.2, 15 July 2026. Not included in
  this repository; `CIP-0179-updated.md` cites it as [IOR memo].
* **CIP-179.** T. Lindseth, R. Wiley, M. Pizenberg. *On-Chain Surveys and Polls* (Proposed),
  version 5, cardano-foundation/CIPs commit `5af1ccf6392d4631232dd832104ffa4f27b983b7`.
  <https://github.com/cardano-foundation/CIPs/tree/master/CIP-0179>
* **zkbk.** <https://github.com/LF-Decentralized-Trust-labs/zkbk>, the implementation of
  [CGLMPS26]. The fork used here: <https://github.com/etairi/zkbk>, branch `bls12-381-credentials`,
  commit `6b52cb5659c1440b0cfc319cfbea40ae2dc7f3d9`.
* **[Gro16]** J. Groth. *On the Size of Pairing-Based Non-interactive Arguments.* EUROCRYPT 2016
  (ePrint 2016/260).
* **CIP-0381.** Plutus support for pairings over BLS12-381.
  <https://github.com/cardano-foundation/CIPs/tree/master/CIP-0381>

[DESIGN §9](docs/DESIGN.md#9-references) has the remaining references.
