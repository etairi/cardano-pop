# cardano-pop: one person, one vote for Cardano governance

A proof of concept (TRL3) of **personhood-weighted voting** on Cardano. Persons answer a
[CIP-179](https://github.com/cardano-foundation/CIPs/tree/master/CIP-0179) survey with a
zero-knowledge proof that they hold a personhood credential, and a Plutus V3 script verifies that
proof on chain. The tally counts one answer per person and shows it next to the usual
stake-weighted DRep vote, with no change to the ledger.

It implements the IOG research memo *Proof of Personhood for Cardano Governance* (v0.2, July 2026),
on top of the proof-of-personhood framework of [Choudhuri et al., ePrint 2026/333](https://eprint.iacr.org/2026/333)
as implemented by [zkbk](https://github.com/LF-Decentralized-Trust-labs/zkbk). Everything runs
on a local Cardano devnet, from the command line or in a web UI.

![The web UI's results screen: the stake says No, the persons say Yes](docs/screenshots/ui/10-results.png)

## What it shows

- **One person, one vote, on chain.** A voter proves in zero knowledge that they hold a valid,
  unexpired credential from an accepted issuer and that they are an adult. They reveal neither who
  they are nor their credential. The proof is a 192-byte Groth16 proof (BLS12-381), made in about
  2 s and verified on chain by the Plutus V3 script `pop_attest` for about 3.05×10⁹ CPU steps,
  31 % of a transaction's CPU budget.
- **No double votes, no Sybils.** Each credential gives one *nullifier* per survey, so a second key
  proved with the same credential replaces the first, and a key without a proof doesn't count.
- **Private votes.** Each vote uses a fresh key and a relayer pays the fee, so the voter's wallet
  never appears on chain. Votes in different surveys are designed to be unlinkable (argued in the
  design under standard assumptions, not demonstrated).
- **A standard survey.** It's a normal CIP-179 v5 survey; the only addition is one optional field
  (key 9) naming the accepted issuers and verifier. CIP-179 tools that ignore unknown keys, as the
  CIP asks, still read the survey. The proposed amendment is in
  [`CIP-0179-updated.md`](CIP-0179-updated.md).
- **Refusals and attacks**, shown in the demo: a duplicate identity, an underage voter, forged
  proofs and issuer keys that would allow forgeries are all refused.

## The demo's result

Two DReps and five persons answer the same question, "Should Cardano fund a personhood pilot?":

| tally | Yes | No | outcome |
|---|---:|---:|---|
| stake-weighted DRep vote | 295.6 ADA (3.2 %) | 8,995.6 ADA (96.8 %) | **No** |
| one person, one vote | 3 persons | 2 persons | **Yes** |
| CIP-179 Keyholder answers without the personhood rule | 4 keys | 4 keys | tie |

One large DRep outvotes everyone by stake, while the persons decide the other way. The Sybil's
answer is excluded and each double vote counts once. Details, including every exclusion and the
measured costs, are in [`docs/RESULTS.md`](docs/RESULTS.md).

## Quick start

Runs natively on **macOS on Apple silicon** (with Rosetta 2) and **Linux x86_64** (glibc ≥ 2.34,
e.g. Ubuntu 22.04+). On other platforms, use [Docker](#docker). You need Rust 1.99,
[Aiken](https://aiken-lang.org) v1.1.24, Python ≥ 3.9, Node.js ≥ 22, `curl` and `lsof`, and
about 3.5 GB of disk. [`docs/GETTING-STARTED.md`](docs/GETTING-STARTED.md) has the details,
including how to install the tools on Linux.

```sh
# Clone this repository and the zkbk fork next to it
git clone https://github.com/etairi/cardano-pop.git
git clone --branch bls12-381-credentials https://github.com/etairi/zkbk.git
git -C zkbk checkout 6b52cb5659c1440b0cfc319cfbea40ae2dc7f3d9
cd cardano-pop

# Build and test (no devnet needed)
cargo test --release --workspace
(cd onchain && ~/.aiken/bin/aiken check)

# Install the local devnet once, then run the whole demo (about 5.5 minutes, checks its own result)
devnet/install.sh
demo/run-demo.sh
```

Or walk through it step by step in the **web UI**: issuer, voter, relayer, results and attacks,
each button running the real commands.

```sh
python3 demo/ui/server.py      # then open http://127.0.0.1:8765
```

Screenshots of every screen are in [`docs/screenshots/ui/`](docs/screenshots/ui).

### Docker

For platforms without a native devnet (Linux arm64, Intel macOS, Windows), or as a convenience
anywhere. The image is `linux/amd64`; it was tested under emulation on Apple silicon:

```sh
docker build --platform linux/amd64 -t cardano-pop .
docker run --rm -it --platform linux/amd64 -p 127.0.0.1:8765:8765 cardano-pop   # web UI on http://127.0.0.1:8765
```

See [Getting started: Docker](docs/GETTING-STARTED.md#docker) for running the demo script in the
container.

## How it works

![How a vote flows](docs/screenshots/flow.png)

1. **Issuers register on chain.** An issuer, here a mock national-ID authority, registers its
   public key in the `issuer_registry` script, which checks the key.
2. **Persons get a credential** from the issuer, off chain. It is bound to a secret key that only
   they hold.
3. **A survey names the accepted issuers.** It is linked from an Info action, so DReps vote on the
   same question.
4. **To vote,** a person makes a fresh key for the survey and a zero-knowledge proof. A relayer
   submits the vote; the `pop_attest` script verifies the proof on chain.
5. **The tally** counts one answer per person and reports the stake-weighted DRep vote beside it,
   never merged with it.

The design, its mapping onto the paper and zkbk, and the security analysis are in
[`docs/DESIGN.md`](docs/DESIGN.md). The protocol is specified byte for byte in
[`docs/SPEC.md`](docs/SPEC.md).

## Status and limitations

This is a research prototype, tested on a local devnet only and not audited. It is not for
production. In particular:

- **Trusted setup:** the Groth16 setup is single-party; a deployment needs a multi-party ceremony.
- **Mock issuer:** "one person" also assumes issuers that check applicants honestly and give each
  person at most one credential key, including across issuers.
- **Revocation:** designed but not yet in the circuit; credentials expire instead.
- **Coercion:** there is no receipt-freeness or coercion resistance.
- **DReps:** DReps are not personhood-checked.

[DESIGN §6–7](docs/DESIGN.md#6-security-analysis) has the full analysis. The memo's open questions
and what a pilot would need are in [DESIGN §1.1](docs/DESIGN.md#11-the-memos-open-questions) and
[§7.1](docs/DESIGN.md#71-requirements-for-a-trl5-pilot).

## Documentation

| document | contents |
|---|---|
| [Getting started](docs/GETTING-STARTED.md) | platforms, setup, running the demo, the web UI, Docker, using `pop` |
| [Demo results](docs/RESULTS.md) | the demo's scenario, its outcome and the measured figures |
| [Design](docs/DESIGN.md) | architecture, security analysis, limitations, the memo's questions |
| [Specification](docs/SPEC.md) | the normative protocol (v1.2) |
| [CIP-179 amendment](CIP-0179-updated.md) ([HTML](CIP-0179-updated.html)) | the full CIP-179 text with the proposed changes in blue |
| [Demo](demo/README.md) · [Web UI](demo/ui/README.md) | the demo script and the web UI in detail |
| [On-chain](onchain/README.md) · [costs](onchain/COSTS.md) | the Aiken validators and their measured execution units |
| [`pop` reference](crates/pop-cli/README.md) | every command of the `pop` tool |
| [Devnet](devnet/README.md) | the local Cardano devnet (Yaci DevKit) |

## Repository layout

| path | contents |
|---|---|
| `crates/` | Rust: `pop-core` (credentials, the circuit, proofs), `cip179` (survey codec and tally), `pop-cli` (the `pop` tool) |
| `onchain/` | the Aiken validators `issuer_registry` and `pop_attest` |
| `devnet/` | scripts for the local Cardano devnet |
| `demo/` | `run-demo.sh`, the web UI (`demo/ui/`) and the recorded runs (`demo/output/`) |
| `artifacts/` | the Groth16 keys and test vectors |
| `docs/` | design, specification, guides, measurements and screenshots |
| `Dockerfile`, `docker/` | the container image |

## License

[Apache License 2.0](LICENSE), copyright 2026 Erkan Tairi, except:

- The CIP-179 text and examples keep CIP-179's [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/legalcode):
  - `CIP-0179-updated.md` and `CIP-0179-updated.html`;
  - `docs/references/CIP-0179-v5/`;
  - `crates/cip179/tests/data/examples_cbor.json`.
- The CIP-108 JSON-LD context embedded in `crates/pop-cli/src/anchor.rs` keeps CIP-108's CC-BY-4.0.
- The web UI's typeface, Figtree (`demo/ui/static/fonts/`, copyright 2022 The Figtree Project
  Authors), keeps the [SIL Open Font License 1.1](demo/ui/static/fonts/OFL.txt).

Code taken from zkbk, which is also Apache-2.0: `crates/pop-core/src/circuit.rs` adapts parts of
the fork's ShowVRC circuit (its header lists the changes), and the research probe holds a verbatim
copy of that file and an instrumented version of it ([`docs/research-probe/`](docs/research-probe/README.md)).

## References

- A. R. Choudhuri, S. Garg, K. Lee, H. Montgomery, G. V. Policharla, R. Sinha. *A Cryptographic
  Framework for Proof of Personhood.* Cryptology ePrint Archive 2026/333.
- F. Miller, R. Willis, P. Krogulski, D. Stanko, K.-E. Ølmheim, J. Diaz Vico. *Proof of Personhood
  for Cardano Governance*, IOG research memo, v0.2, 15 July 2026 (not included).
- T. Lindseth, R. Wiley, M. Pizenberg. *CIP-179: On-Chain Surveys and Polls*, cardano-foundation/CIPs.
- zkbk: [upstream](https://github.com/LF-Decentralized-Trust-labs/zkbk), and the
  [fork used here](https://github.com/etairi/zkbk) (branch `bls12-381-credentials`, commit `6b52cb5`).
