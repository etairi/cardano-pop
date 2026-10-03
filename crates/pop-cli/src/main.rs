//! `pop`: the command-line tool of the personhood-gated CIP-179 surveys prototype
//! (`docs/SPEC.md` v1.2). It drives the whole flow on the local devnet: Groth16 keys and
//! on-chain scripts, issuers and their registry entries, holders and their credentials, CIP-179
//! surveys linked from Info actions, DRep votes, attested Keyholder responses relayed for the
//! voter, and the tally. See `crates/pop-cli/README.md`.
//!
//! Output convention: results are printed on stdout as `key: value` lines (or JSON for the
//! `show`/`status` commands); progress and warnings go to stderr.

mod anchor;
mod answers;
mod cardano;
mod chaindata;
mod ctx;
mod deployment;
mod gov;
mod holder;
mod http;
mod issuer;
mod ogmios;
mod package;
mod registry;
mod relay;
mod spec;
mod status;
mod survey;
mod tally;
mod time;
mod txcbor;
mod uplc;
mod vote;
mod wallet;
mod yaci;

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "pop", version, about = "Personhood-gated CIP-179 surveys on the local Cardano devnet (docs/SPEC.md v1.2)")]
struct Cli {
    /// State directory (wallets, issuers, holders, credentials, packages, surveys, reports).
    #[arg(long, global = true, env = "POP_STATE")]
    state: Option<PathBuf>,
    /// deployment.json (written by `onchain build`, completed by `deploy`).
    #[arg(long, global = true, env = "POP_DEPLOYMENT")]
    deployment: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Groth16 keys: keep artifacts/keys if present, else set up with OS randomness; prints circuit_id.
    Setup {
        /// Also load the 72 MB proving key and check that it matches the verifying key.
        #[arg(long)]
        check_pk: bool,
    },
    /// Compile and parameterise the on-chain scripts.
    #[command(subcommand)]
    Onchain(OnchainCmd),
    /// Publish the reference scripts and register pop_attest's reward account.
    Deploy {
        /// The wallet that pays.
        #[arg(long)]
        funder: String,
        /// Deploy again even if deployment.json records a deployment on this chain.
        #[arg(long)]
        force: bool,
    },
    /// Wallets (payment + stake keys, base address).
    #[command(subcommand)]
    Wallet(WalletCmd),
    /// Personhood-credential issuers.
    #[command(subcommand)]
    Issuer(IssuerCmd),
    /// Credential holders.
    #[command(subcommand)]
    Holder(HolderCmd),
    /// DReps.
    #[command(subcommand)]
    Drep(DrepCmd),
    /// CIP-179 surveys.
    #[command(subcommand)]
    Survey(SurveyCmd),
    /// Governance actions.
    #[command(subcommand)]
    Gov(GovCmd),
    /// Votes of persons (the voter side).
    #[command(subcommand)]
    Vote(VoteCmd),
    /// The relayer side of person votes.
    #[command(subcommand)]
    Relay(RelayCmd),
    /// Tally a survey: CIP-179 v5 + the personhood rule (SPEC §8) + stake-weighted DRep votes.
    Tally {
        /// The survey `TXID#INDEX`.
        #[arg(long, required_unless_present = "offline")]
        survey: Option<String>,
        /// Output directory (default STATE/reports/SURVEY).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Re-run the tally on the inputs saved in an earlier output directory and compare.
        #[arg(long, conflicts_with = "survey")]
        offline: Option<PathBuf>,
    },
    /// The chain.
    #[command(subcommand)]
    Chain(ChainCmd),
    /// The state directory and the devnet at a glance.
    Status,
}

#[derive(Subcommand)]
enum OnchainCmd {
    /// aiken build (on a copy of onchain/), apply (registry_policy, vk) to pop_attest, write deployment.json.
    Build {
        /// The Aiken project (default REPO/onchain).
        #[arg(long)]
        onchain: Option<PathBuf>,
        /// The verifying key (default artifacts/keys/attest.vk).
        #[arg(long)]
        vk: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum WalletCmd {
    /// Create a wallet.
    New {
        /// Wallet name.
        name: String,
    },
    /// Fund a wallet from the devnet faucet (whole ADA).
    Fund {
        /// Wallet name.
        name: String,
        /// Whole ADA.
        ada: u64,
    },
    /// Show one or all wallets (JSON).
    Show {
        /// Wallet name (default: all).
        name: Option<String>,
    },
}

#[derive(Subcommand)]
enum IssuerCmd {
    /// Create an issuer: Jubjub key and an admin wallet `NAME-admin`.
    Init {
        /// Issuer name.
        name: String,
    },
    /// Register the issuer's registry entry (mint the NFT with Register{seed, prf_hint}).
    Register {
        /// Issuer name.
        name: String,
        /// Admin wallet (default `NAME-admin`).
        #[arg(long)]
        admin: Option<String>,
        /// Register another entry even if one exists on this chain.
        #[arg(long)]
        force: bool,
    },
    /// Issue a credential for a request (mock PAV oracle: one PRF key per identifier).
    Issue {
        /// Issuer name.
        name: String,
        /// The holder's request file.
        #[arg(long)]
        request: PathBuf,
        /// Credential validity in days.
        #[arg(long, default_value_t = 365)]
        validity_days: u32,
        /// Credential file (default STATE/credentials/ISSUER-ridN-UTC.json).
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum HolderCmd {
    /// Create a holder (PRF key K, Schnorr key).
    Init {
        /// Holder name.
        name: String,
    },
    /// Write an issuance request for an issuer.
    Request {
        /// Holder name.
        name: String,
        /// Issuer name (its key from the state directory, checked against its registry entry).
        #[arg(long)]
        issuer: String,
        /// Name attribute (at most 24 bytes).
        #[arg(long)]
        full_name: String,
        /// Date of birth, YYYY-MM-DD.
        #[arg(long)]
        dob: String,
        /// Citizenship enum value (0–3).
        #[arg(long)]
        citizenship: u8,
        /// Real-world identifier (the mock PAV oracle admits each identifier once).
        #[arg(long)]
        id: String,
        /// Request file (default STATE/holders/NAME/requests/ISSUER.json).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Verify and store a credential.
    Accept {
        /// Holder name.
        name: String,
        /// The credential file from the issuer.
        #[arg(long)]
        credential: PathBuf,
    },
}

#[derive(Subcommand)]
enum DrepCmd {
    /// Register the wallet as a DRep and delegate its own vote to it.
    Register {
        /// Wallet name.
        name: String,
    },
    /// Vote on a governance action, optionally with a CIP-179 DRep response in the same transaction.
    Vote {
        /// Wallet name (a registered DRep).
        name: String,
        /// `TXID#INDEX`.
        #[arg(long)]
        action: String,
        /// yes, no or abstain.
        #[arg(long)]
        vote: String,
        /// `{"survey": "TXID#INDEX", "answers": …}` (JSON text or @file).
        #[arg(long)]
        survey_response: Option<String>,
    },
}

#[derive(Subcommand)]
enum SurveyCmd {
    /// Submit a CIP-179 v5 definition (key 9 from deployment.json when the spec asks for personhood).
    Create {
        /// Owner wallet (its payment key is the owner credential and required signer).
        #[arg(long)]
        owner: String,
        /// Survey spec JSON (see README).
        #[arg(long)]
        spec: PathBuf,
        /// Override the spec's end_epoch.
        #[arg(long)]
        end_epoch: Option<u64>,
        /// With end_epoch "auto": wait for the next epoch if fewer slots remain in this one.
        #[arg(long, default_value_t = 120)]
        min_epoch_slots: u64,
        /// List registry entries without a valid issuer authorization.
        #[arg(long)]
        allow_unauthorized: bool,
    },
    /// Show a survey definition read from the chain (JSON).
    Show {
        /// `TXID#INDEX`.
        survey: String,
    },
}

#[derive(Subcommand)]
enum GovCmd {
    /// Propose an Info action whose CIP-108 anchor links the survey (body.cip179).
    InfoAction {
        /// Wallet that pays the deposit (returned to its reward account).
        #[arg(long)]
        proposer: String,
        /// The survey `TXID#INDEX`.
        #[arg(long)]
        survey: String,
        /// Anchor title (default "Info: " and the survey title).
        #[arg(long)]
        title: Option<String>,
        /// Put `BASE/FILE` in the anchor URL instead of the built-in anchor server's URL.
        #[arg(long)]
        anchor_url_base: Option<String>,
    },
    /// Serve STATE/anchors over HTTP on 127.0.0.1 (foreground) for external readers of the anchors.
    ServeAnchors {
        /// Port.
        #[arg(long, default_value_t = anchor::DEFAULT_PORT)]
        port: u16,
    },
}

#[derive(Subcommand)]
enum VoteCmd {
    /// Fresh key kh for the survey, Groth16 attestation, Keyholder response → package for a relayer.
    Prepare {
        /// Holder name.
        holder: String,
        /// The survey `TXID#INDEX`.
        #[arg(long)]
        survey: String,
        /// Issuer whose credential (and registry entry) to use.
        #[arg(long)]
        issuer: String,
        /// Answers JSON (text or @file), e.g. {"0": "Yes"}.
        #[arg(long)]
        answers: String,
        /// A new kh even if one exists for this survey.
        #[arg(long)]
        new_key: bool,
        /// Package file (default STATE/packages/pkg-RANDOM.json, a name that does not identify the holder).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Witness a relayer-built transaction with kh (after checking what it carries).
    Cosign {
        /// Holder name.
        holder: String,
        /// The unsigned transaction from `relay build`.
        #[arg(long)]
        tx: PathBuf,
        /// The latest upper validity bound accepted, in slots after the tip (a relayer must not be
        /// able to hold the vote back and submit it after a newer one).
        #[arg(long, default_value_t = relay::DEFAULT_TTL)]
        max_ttl: u64,
        /// Witness file (default witness-HOLDER.json next to the transaction).
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// A new response by the same kh, without a proof (a package for the relayer).
    Change {
        /// Holder name.
        holder: String,
        /// The survey `TXID#INDEX`.
        #[arg(long)]
        survey: String,
        /// Answers JSON (text or @file).
        #[arg(long)]
        answers: String,
        /// Package file (default STATE/packages/pkg-RANDOM.json, a name that does not identify the holder).
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum RelayCmd {
    /// Build the vote transaction for a package (unsigned body).
    Build {
        /// The relayer's wallet (pays the fee and the collateral).
        relayer: String,
        /// The vote package.
        #[arg(long)]
        package: PathBuf,
        /// Transaction file (default STATE/tx/UTC-relay/body.json).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Validity after the tip, in slots (also bounded by the UTC day, the survey's end_epoch and the forecast horizon).
        #[arg(long, default_value_t = relay::DEFAULT_TTL)]
        ttl: u64,
    },
    /// Add the relayer's witness, assemble with the voter's, submit, wait.
    Submit {
        /// The relayer's wallet.
        relayer: String,
        /// The transaction from `relay build`.
        #[arg(long)]
        tx: PathBuf,
        /// The voter's witness from `vote cosign`.
        #[arg(long)]
        witness: PathBuf,
    },
}

#[derive(Subcommand)]
enum ChainCmd {
    /// The tip (node, Yaci Store) and the UTC day.
    Tip,
}

/// JSON given inline or as `@file`.
fn json_arg(s: &str) -> Result<serde_json::Value> {
    let text = match s.strip_prefix('@') {
        Some(p) => std::fs::read_to_string(p).with_context(|| format!("reading {p}"))?,
        None => s.to_string(),
    };
    serde_json::from_str(&text).with_context(|| format!("not valid JSON: {text}"))
}

fn text_arg(s: &str) -> Result<String> {
    Ok(match s.strip_prefix('@') {
        Some(p) => std::fs::read_to_string(p).with_context(|| format!("reading {p}"))?,
        None => s.to_string(),
    })
}

fn run(cli: Cli) -> Result<()> {
    if let Cmd::Tally { offline: Some(dir), .. } = &cli.cmd {
        return tally::offline(dir);
    }
    let ctx = ctx::Ctx::new(cli.state, cli.deployment)?;
    match cli.cmd {
        Cmd::Setup { check_pk } => deployment::setup(&ctx, check_pk),
        Cmd::Onchain(OnchainCmd::Build { onchain, vk }) => deployment::onchain_build(&ctx, onchain, vk),
        Cmd::Deploy { funder, force } => deployment::deploy(&ctx, &funder, force),
        Cmd::Wallet(WalletCmd::New { name }) => wallet::new(&ctx, &name),
        Cmd::Wallet(WalletCmd::Fund { name, ada }) => wallet::fund(&ctx, &name, ada),
        Cmd::Wallet(WalletCmd::Show { name }) => wallet::show(&ctx, name.as_deref()),
        Cmd::Issuer(IssuerCmd::Init { name }) => issuer::init(&ctx, &name),
        Cmd::Issuer(IssuerCmd::Register { name, admin, force }) => issuer::register(&ctx, &name, admin.as_deref(), force),
        Cmd::Issuer(IssuerCmd::Issue { name, request, validity_days, out }) => issuer::issue(&ctx, &name, &request, validity_days, out),
        Cmd::Holder(HolderCmd::Init { name }) => holder::init(&ctx, &name),
        Cmd::Holder(HolderCmd::Request { name, issuer, full_name, dob, citizenship, id, out }) => holder::request(
            &ctx,
            &name,
            &holder::RequestArgs { issuer: &issuer, full_name: &full_name, dob: &dob, citizenship, id: &id },
            out,
        ),
        Cmd::Holder(HolderCmd::Accept { name, credential }) => holder::accept(&ctx, &name, &credential),
        Cmd::Drep(DrepCmd::Register { name }) => gov::drep_register(&ctx, &name),
        Cmd::Drep(DrepCmd::Vote { name, action, vote, survey_response }) => {
            let response = survey_response.as_deref().map(text_arg).transpose()?;
            gov::drep_vote(&ctx, &name, &gov::parse_action_id(&action)?, &vote, response.as_deref())
        }
        Cmd::Survey(SurveyCmd::Create { owner, spec, end_epoch, min_epoch_slots, allow_unauthorized }) => {
            survey::create(&ctx, &survey::CreateArgs { owner: &owner, spec: &spec, end_epoch, min_epoch_slots, allow_unauthorized })
        }
        Cmd::Survey(SurveyCmd::Show { survey: s }) => survey::show(&ctx, &survey::parse_survey_ref(&s)?),
        Cmd::Gov(GovCmd::InfoAction { proposer, survey: s, title, anchor_url_base }) => {
            gov::info_action(&ctx, &gov::InfoArgs { proposer: &proposer, survey: survey::parse_survey_ref(&s)?, title, anchor_url_base })
        }
        Cmd::Gov(GovCmd::ServeAnchors { port }) => {
            let dir = ctx.dir("anchors")?;
            let server = anchor::Server::start(&dir, port)?;
            println!("serving {} at http://127.0.0.1:{}/ (Ctrl-C stops)", dir.display(), server.port());
            loop {
                std::thread::park();
            }
        }
        Cmd::Vote(VoteCmd::Prepare { holder, survey: s, issuer, answers, new_key, out }) => {
            let answers = json_arg(&answers)?;
            vote::prepare(
                &ctx,
                &vote::PrepareArgs {
                    holder: &holder,
                    survey: survey::parse_survey_ref(&s)?,
                    issuer: &issuer,
                    answers: &answers,
                    new_key,
                    out,
                },
            )
        }
        Cmd::Vote(VoteCmd::Cosign { holder, tx, max_ttl, out }) => vote::cosign(&ctx, &holder, &tx, max_ttl, out),
        Cmd::Vote(VoteCmd::Change { holder, survey: s, answers, out }) => {
            vote::change(&ctx, &holder, &survey::parse_survey_ref(&s)?, &json_arg(&answers)?, out)
        }
        Cmd::Relay(RelayCmd::Build { relayer, package, out, ttl }) => relay::build(&ctx, &relayer, &package, out, ttl),
        Cmd::Relay(RelayCmd::Submit { relayer, tx, witness }) => relay::submit(&ctx, &relayer, &tx, &witness),
        Cmd::Tally { survey: s, out, .. } => {
            tally::tally(&ctx, &survey::parse_survey_ref(s.as_deref().expect("required unless --offline"))?, out)
        }
        Cmd::Chain(ChainCmd::Tip) => gov::chain_tip(&ctx),
        Cmd::Status => status::status(&ctx),
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
        let c =
            Cli::try_parse_from(["pop", "vote", "prepare", "alice", "--survey", "ab#0", "--issuer", "gov-id", "--answers", "{\"0\": 1}"])
                .unwrap();
        assert!(matches!(c.cmd, Cmd::Vote(VoteCmd::Prepare { .. })));
        assert!(Cli::try_parse_from(["pop", "tally"]).is_err(), "--survey or --offline");
        assert!(Cli::try_parse_from(["pop", "tally", "--offline", "d"]).is_ok());
        assert_eq!(json_arg("{\"a\": 1}").unwrap()["a"], 1);
        assert!(json_arg("{").is_err());
    }
}
