# Fixtures for `pop`

Survey specs used to test `pop survey create` on the devnet (format: `crates/pop-cli/README.md`,
"Survey spec"):

* `pilot-survey.json`: the survey of the end-to-end demo (`demo/run-demo.sh`). One required
  single-choice question "Should Cardano fund a personhood pilot?" `[Yes, No, Abstain]`, roles
  DRep and Keyholder, `end_epoch: "auto"`, and a personhood policy (key 9) accepting the registry
  entry of the issuer `mock-nid` of the state directory.
* `survey.json`: DRep and Keyholder roles, `end_epoch: "auto"`, a required single-choice question
  and a rating question, and a personhood policy (key 9) accepting the registry entry of the
  issuer `gov-id` of the state directory. Used by the `pop` command examples.
* `survey-no-personhood.json`: a control survey without key 9 (Keyholder only); `vote prepare`
  refuses it, and its tally has no personhood section.

`demo/state/` (the default `--state` of `pop`) holds the wallets, keys and records of the last
run; it is tied to the chain that run used (deployments and registry entries record the chain's
system start, and `pop` refuses stale ones). `demo/output/` holds the recorded runs (versioned,
unlike `demo/state/`).
