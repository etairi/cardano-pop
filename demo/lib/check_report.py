#!/usr/bin/env python3
"""Read a `pop tally` report directory and print the three results side by side, then check the
expected outcome of the demo. Exits non-zero (with a message) if any expectation fails, so the
demo is self-verifying.

Usage:
    check_report.py <report-dir> --sybil-kh HEX [--expect-person-yes N --expect-person-no N
                    --expect-persons N --expect-stake-winner {Yes,No}]
                    [--invalid-tx TXID --invalid-voter HEX]
                    [--rogue-tx TXID --fake-voter HEX --fake-nullifier HEX --honest-voter HEX]
                    [--small-order DIR --registry-policy HEX]

<report-dir> holds report.json (the cip179 SurveyReport) and ledger.json (the stake-weighted
section and the data-source checks), both written by `pop tally`.

The report must apply the SPEC v1.2 rules: `report_version` 3, a ruleset that contains the
registry-entry rule of SPEC §8 rule 5 (a listed entry that breaks the Register rules of SPEC §6.1,
an ipk of small order among them, makes the deployment unaccepted), and every listed issuer entry
with `datum_check` "passes".

--small-order DIR checks the demo's adversary step (run-demo.sh section 1) from the files it kept
in DIR: the Register transactions for the issuer keys (0, 1) and (0, q - 1) were refused by
`cardano-cli transaction build` with a script failure of issuer_registry (--registry-policy) in its
minting purpose, after the Python evaluation of the Register rules found only the small-order rule
broken; the control (a key of prime order) was built from the same seed with arguments that differ
only in the datum, the redeemer and the output's ADA, broke no rule and passed the evaluator; and
afterwards no UTxO at the registry address held the NFT of that seed or an entry with ipk_x = 0.

The stake-weighted result is checked, not assumed: the totals must come from the node's DRep
stake distribution with every voting DRep in it, Yaci Store must agree with the node, the totals
must equal the sum of the listed DReps' voting power, both totals must be positive, and the
expected winner must win strictly (a tie, or two zero totals, is a failure, never a winner).

The optional arguments check two regression transactions of the demo:
  * --invalid-tx: a transaction submitted with is_valid = false that carries an attestation of
    --invalid-voter (a second key of an honest person) and that key's response. The tally must list
    it among the ignored transactions, mark its attestation entries ignored (transaction invalid),
    and never let --invalid-voter be an eligible key (SPEC §8 rule 1).
  * --rogue-tx: a valid transaction with two script withdrawals: an always-succeeding script whose
    redeemer is an attestation-shaped entry for --fake-voter / --fake-nullifier, and pop_attest's
    with an honest entry for --honest-voter. The fake entry must not appear in the attestation audit
    at all, and the honest entry must bind its voter (the withdraw redeemers are mapped to reward
    accounts in the ledger's order).
"""
from __future__ import annotations

import argparse
import json
import os
import sys

# SPEC preamble: BLS12-381 Fr = the Jubjub base field.
Q = 0x73EDA753299D7D483339D80809A1D80553BDA402FFFE5BFEFFFFFFFF00000001
REPORT_VERSION = 3  # SPEC v1.2
# The rule of SPEC §8 rule 5 for registry entries that break SPEC §6.1, as `pop tally` states it
# (crates/cip179/src/tally.rs): its opening words and the parts this demo relies on.
REGISTRY_RULE_PREFIX = "registry entries and SPEC §6.1"
REGISTRY_RULE_PHRASES = ("ipk on Jubjub and not of small order", "prf_base = H(ipk)",
                         "unaccepted deployment: registry entry violates SPEC §6.1")
SMALL_ORDER_KEYS = {"identity": [0, 1], "order2": [0, Q - 1]}
SMALL_ORDER_NAMES = {"identity": "(0, 1), the identity", "order2": "(0, q - 1), of order 2"}
SMALL_ORDER_RULE = "ipk not of small order"
# cardano-cli 11.0's message for a failing minting script (the first, and only, policy id), and
# the script purpose it prints with the script's arguments
MINT_FAILURE = "the script for policyId 0 (in ascending order of the PolicyIds) failed with"
MINT_PURPOSE = "ScriptInfo: MintingScript "


def single_choice_counts(question: dict) -> dict:
    """{label: count} for a single-choice question result."""
    res = question.get("result", {})
    if res.get("type") != "single_choice":
        return {}
    return {o.get("label") or f"#{o['index']}": o["count"] for o in res["options"]}


def role_q0(report: dict, role: str) -> dict:
    for r in report.get("roles", []):
        if r["role"] == role and r.get("questions"):
            return single_choice_counts(r["questions"][0])
    return {}


def winner(counts: dict) -> str:
    """The label with the most votes among Yes/No: 'tie' for equal counts, 'none' when both are
    zero or absent."""
    yes, no = counts.get("Yes", 0), counts.get("No", 0)
    if yes == 0 and no == 0:
        return "none"
    if yes == no:
        return "tie"
    return "Yes" if yes > no else "No"


def status_name(a: dict) -> str:
    s = a.get("status")
    return s.get("status", "?") if isinstance(s, dict) else str(s)


def registry_entry_checks(report: dict, errors: list) -> str:
    """SPEC v1.2 report properties: report_version, the registry-entry rule, datum checks."""
    if report.get("report_version") != REPORT_VERSION:
        errors.append(f"report_version = {report.get('report_version')!r}, expected {REPORT_VERSION} (SPEC v1.2)")
    rules = [r for r in report.get("rules", []) if isinstance(r, str) and r.startswith(REGISTRY_RULE_PREFIX)]
    if len(rules) != 1 or not all(p in rules[0] for p in REGISTRY_RULE_PHRASES):
        errors.append(f"the ruleset does not state the registry-entry rule of SPEC §8 rule 5 / §6.1 "
                      f"(rules starting {REGISTRY_RULE_PREFIX!r}: {len(rules)})")
    per_issuer = (report.get("personhood") or {}).get("per_issuer") or []
    if not per_issuer:
        errors.append("the report lists no issuer entry")
    checks = [e.get("datum_check") for e in per_issuer]
    for e in per_issuer:
        if e.get("datum_check") != "passes":
            errors.append(f"listed issuer entry {e.get('issuer')} has datum_check {e.get('datum_check')!r}, "
                          "expected 'passes' (SPEC §6.1)")
    return f"report_version {report.get('report_version')}; registry-entry rule stated: {len(rules) == 1}; " \
           f"datum_check of the {len(per_issuer)} listed entr{'y' if len(per_issuer) == 1 else 'ies'}: {checks}"


def _read(path: str) -> str | None:
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def _normalized_args(path: str) -> list | None:
    """build-args.txt with the datum and redeemer file paths and the registry output's ADA blanked
    (the paths are absolute, so a moved run directory still compares equal)."""
    text = _read(path)
    if text is None:
        return None
    out = []
    for a in text.splitlines():
        if out and out[-1] in ("--tx-out-inline-datum-file", "--mint-reference-tx-in-redeemer-file"):
            a = "<" + os.path.basename(a) + ">"
        elif out and out[-1] == "--tx-out":
            addr, _, rest = a.partition("+")
            a = addr + "+<lovelace>+" + rest.partition("+")[2]
        out.append(a)
    return out


def small_order_checks(d: str, policy: str | None, errors: list) -> list:
    """The adversary step's evidence (see the module documentation); returns lines to print."""
    lines = []
    if not policy:
        errors.append("--small-order needs --registry-policy")
        return lines
    keys = {}
    for case in ("prime", *SMALL_ORDER_KEYS):
        text = _read(os.path.join(d, case, "key.json"))
        if text is None:
            errors.append(f"small-order step: {case}/key.json is missing (did the step run?)")
            continue
        keys[case] = json.loads(text)
        k = keys[case]
        failing = [r["rule"] for r in k.get("rules", []) if not r.get("holds")]
        exit_code = (_read(os.path.join(d, case, "build.exit")) or "").strip()
        has_body = os.path.exists(os.path.join(d, case, "body.json"))
        if k.get("registry_policy") != policy:
            errors.append(f"small-order step {case}: built for registry {k.get('registry_policy')}, expected {policy}")
        if case == "prime":
            if failing or k.get("order") != "ell":
                errors.append(f"small-order control: key of order {k.get('order')}, failing rules {failing}")
            if exit_code != "0" or not has_body:
                errors.append(f"small-order control: the build did not succeed (exit {exit_code!r}, body {has_body})")
            lines.append(f"control, a key of order ell: rules {'all hold' if not failing else failing}; "
                         f"transaction build exit {exit_code}, body written: {has_body} (not submitted)")
            continue
        err = _read(os.path.join(d, case, "build.err")) or ""
        refused = exit_code not in ("", "0") and not has_body
        by_registry = MINT_FAILURE in err and f"Script hash: 581c{policy}" in err and MINT_PURPOSE + policy in err
        if k.get("ipk") != SMALL_ORDER_KEYS[case]:
            errors.append(f"small-order step {case}: ipk {k.get('ipk')}, expected {SMALL_ORDER_KEYS[case]}")
        if failing != [SMALL_ORDER_RULE]:
            errors.append(f"small-order step {case}: failing Register rules {failing}, expected only [{SMALL_ORDER_RULE!r}]")
        if not refused:
            errors.append(f"small-order step {case}: the Register transaction was not refused (exit {exit_code!r}, body {has_body})")
        if not by_registry:
            errors.append(f"small-order step {case}: the refusal is not a failure of issuer_registry {policy} in its "
                          "minting purpose")
        lines.append(f"ipk = {SMALL_ORDER_NAMES[case]}: rules failing {failing}; transaction build exit {exit_code}, "
                     f"refused by issuer_registry's minting purpose: {refused and by_registry}")
    if set(keys) == {"prime", *SMALL_ORDER_KEYS}:
        seeds = {k["seed"] for k in keys.values()}
        names = {k["asset_name"] for k in keys.values()}
        if len(seeds) != 1 or len(names) != 1:
            errors.append(f"small-order step: the three Registers do not share one seed / NFT ({seeds}, {names})")
        control = _normalized_args(os.path.join(d, "prime", "build-args.txt"))
        for case in SMALL_ORDER_KEYS:
            if control is None or _normalized_args(os.path.join(d, case, "build-args.txt")) != control:
                errors.append(f"small-order step {case}: its build arguments differ from the control's in more than "
                              "the datum, the redeemer and the output's ADA")
        utxos = json.loads(_read(os.path.join(d, "registry-utxos.json")) or "null")
        if not isinstance(utxos, dict):
            errors.append("small-order step: registry-utxos.json is missing or unreadable")
        else:
            entries = []
            for txin, u in utxos.items():
                nfts = list((u.get("value") or {}).get(policy, {}))
                if not nfts:
                    continue
                datum = u.get("inlineDatum") or {}
                try:
                    ipk_x = datum["fields"][0]["int"]
                except (KeyError, IndexError, TypeError):
                    ipk_x = None
                entries.append((txin, nfts, ipk_x))
                if ipk_x is None or ipk_x == 0:
                    errors.append(f"registry UTxO {txin} holds an entry with ipk_x = {ipk_x!r}")
                if names & set(nfts):
                    errors.append(f"registry UTxO {txin} holds the NFT of the adversary's seed")
            lines.append(f"registry address afterwards: {len(utxos)} UTxO(s), {len(entries)} with a registry NFT, "
                         f"ipk_x = 0 in none: {all(e[2] not in (None, 0) for e in entries)}; the adversary's NFT "
                         f"{next(iter(names))[:16]}… in none: {not any(names & set(e[1]) for e in entries)}")
    return lines


def main(argv: list[str]) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("report_dir")
    p.add_argument("--sybil-kh", required=True, help="Sybil wallet payment key hash (must be CIP-179-counted but personhood-excluded)")
    p.add_argument("--expect-person-yes", type=int, default=3)
    p.add_argument("--expect-person-no", type=int, default=2)
    p.add_argument("--expect-persons", type=int, default=5)
    p.add_argument("--expect-stake-winner", choices=["Yes", "No"], default="No")
    p.add_argument("--invalid-tx")
    p.add_argument("--invalid-voter")
    p.add_argument("--rogue-tx")
    p.add_argument("--fake-voter")
    p.add_argument("--fake-nullifier")
    p.add_argument("--honest-voter")
    p.add_argument("--small-order", help="the run's small-order/ directory (the adversary's Register attempts)")
    p.add_argument("--registry-policy", help="the deployed issuer_registry's hash (= policy id)")
    args = p.parse_args(argv)

    report = json.load(open(os.path.join(args.report_dir, "report.json")))
    ledger = json.load(open(os.path.join(args.report_dir, "ledger.json")))
    errors = []

    ph = report.get("personhood")
    if not ph or ph.get("status") != "applied":
        print(f"FAIL: personhood tally not applied (status {ph and ph.get('status')})", file=sys.stderr)
        return 1

    person_counts = single_choice_counts(ph["questions"][0])
    persons = ph["persons"]
    kh_counts = role_q0(report, "keyholder")
    drep_counts = role_q0(report, "drep")

    # inputs: nothing skipped, every label-17 value verified against the auxiliary-data hash
    inputs = ledger.get("inputs") or {}
    if inputs.get("complete") is not True:
        errors.append(f"the tally's inputs are incomplete: {json.dumps(inputs)}")

    # stake-weighted totals per vote (lovelace) from the linked action
    stake = {}
    actions = ledger.get("actions", [])
    if len(actions) != 1:
        errors.append(f"expected one linked action, found {len(actions)}")
    else:
        a = actions[0]
        stake = {vote: t.get("lovelace", 0) for vote, t in a.get("totals", {}).items()}
        if not a.get("attached"):
            errors.append("the survey is not attached to the linked action")
        if not str(a.get("power_source", "")).startswith("node"):
            errors.append(f"the stake-weighted totals do not come from the node's distribution ({a.get('power_source')!r})")
        if a.get("complete") is not True:
            errors.append("a voting DRep is not in the node's DRep stake distribution (counted as 0)")
        if a.get("sources_agree") is not True:
            errors.append("Yaci Store's DRep voting power differs from the node's distribution")
        node_sum = {}
        for d in a.get("dreps", []):
            node_sum[d["vote"]] = node_sum.get(d["vote"], 0) + (d.get("voting_power_node") or 0)
        if node_sum != stake:
            errors.append(f"the totals {stake} are not the sum of the DReps' node voting power {node_sum}")
    stake_counts = {"Yes": stake.get("yes", 0), "No": stake.get("no", 0)}
    stake_winner = winner(stake_counts)
    if min(stake_counts.values()) <= 0:
        errors.append(f"a stake-weighted total is not positive (yes {stake_counts['Yes']}, no {stake_counts['No']} lovelace)")

    # Sybil: counted under CIP-179 (role tally) but personhood verdict not_attested
    sybil_counted = False
    sybil_verdict = None
    superseded = 0
    for a in report.get("audit", []):
        cred = a.get("credential") or {}
        if cred.get("hash") == args.sybil_kh and a.get("role") == "keyholder":
            sybil_counted = a.get("counted", False)
            sybil_verdict = (a.get("personhood") or {}).get("verdict")
        if a.get("role") == "keyholder" and (a.get("personhood") or {}).get("verdict") == "attestation_superseded":
            superseded += 1

    def ada(lovelace: int) -> str:
        return f"{lovelace / 1_000_000:.6f}"

    print("=" * 78)
    print("RESULTS (survey {})".format(report["survey"]["tx_id"][:16] + "#" + str(report["survey"]["index"])))
    print("=" * 78)
    print("\nStake-weighted DRep vote on the linked Info action (ledger; the node's DRep stake distribution):")
    for v in ("yes", "no", "abstain"):
        if v in stake:
            print(f"    {v:8s} {ada(stake[v]):>16s} ADA")
    print(f"    -> stake-weighted winner: {stake_winner}")

    print("\nCIP-179 v5 responses by role (no personhood dedup):")
    print(f"    DRep (0)      : {drep_counts}")
    print(f"    Keyholder (4) : {kh_counts}")

    print("\nPersonhood, one person one vote (SPEC §8):")
    print(f"    persons (distinct nullifiers): {persons}")
    print(f"    counted responses           : {ph['counted_responses']}")
    print(f"    Q0 results                  : {person_counts}")
    person_winner = winner(person_counts)
    print(f"    -> person-weighted winner: {person_winner}")

    print(f"\nSybil (no attestation): CIP-179-counted={sybil_counted}, personhood verdict={sybil_verdict!r}")
    print(f"Keyholder responses whose key's attestation was superseded (double votes): {superseded}")

    # ---- SPEC v1.2: registry entries ----------------------------------------------------------
    print(f"\nRegistry entries (SPEC v1.2 §6.1, §8 rule 5): {registry_entry_checks(report, errors)}")
    if args.small_order:
        print("Issuer keys of small order, Register refused at build by the ledger's evaluator "
              "(cardano-cli transaction build; not submitted):")
        for line in small_order_checks(args.small_order, args.registry_policy, errors):
            print(f"    {line}")

    # ---- regression transactions -----------------------------------------------------------
    audit = ph.get("attestation_audit", [])
    if args.invalid_tx:
        ignored = [t["tx"]["tx_hash"] for t in report.get("ignored_transactions", [])]
        entries = [a for a in audit if a["tx"]["tx_hash"] == args.invalid_tx]
        print(f"\nPhase-2-invalid transaction {args.invalid_tx[:16]}…: listed as ignored={args.invalid_tx in ignored}; "
              f"its attestation entries: {[status_name(a) + ':' + json.dumps(a.get('status')) for a in entries]}")
        if args.invalid_tx not in ignored:
            errors.append("the is_valid = false transaction is not among the ignored transactions")
        if not entries:
            errors.append("the is_valid = false transaction's attestation entries are missing from the audit")
        for a in entries:
            if status_name(a) != "ignored" or "transaction_invalid" not in json.dumps(a.get("status")):
                errors.append(f"an attestation entry of the is_valid = false transaction is not ignored as invalid: {a.get('status')}")
        if args.invalid_voter and any(a["voter_kh"] == args.invalid_voter and status_name(a) == "binding" for a in audit):
            errors.append("the key attested only in the is_valid = false transaction is eligible")
    if args.rogue_tx:
        fakes = [a for a in audit if a["voter_kh"] == args.fake_voter or (args.fake_nullifier and a["nullifier"] == args.fake_nullifier)]
        honest = [a for a in audit if a["tx"]["tx_hash"] == args.rogue_tx and a["voter_kh"] == args.honest_voter]
        print(f"Two-withdrawal transaction {args.rogue_tx[:16]}…: fake entries in the audit: {len(fakes)}; "
              f"honest entry: {[status_name(a) for a in honest]}")
        if fakes:
            errors.append(f"the attestation-shaped redeemer of the rogue withdrawal was taken for pop_attest's: {fakes}")
        if [status_name(a) for a in honest] != ["binding"]:
            errors.append("the honest pop_attest entry of the two-withdrawal transaction does not bind its voter")
    print("=" * 78)

    # ---- expectations -------------------------------------------------------------------------
    py, pn = person_counts.get("Yes", 0), person_counts.get("No", 0)
    if py != args.expect_person_yes:
        errors.append(f"personhood Yes = {py}, expected {args.expect_person_yes}")
    if pn != args.expect_person_no:
        errors.append(f"personhood No = {pn}, expected {args.expect_person_no}")
    if persons != args.expect_persons:
        errors.append(f"persons = {persons}, expected {args.expect_persons}")
    if not sybil_counted:
        errors.append("Sybil response is not counted under CIP-179 (it should be)")
    if sybil_verdict != "not_attested":
        errors.append(f"Sybil personhood verdict = {sybil_verdict!r}, expected 'not_attested'")
    if superseded < 1:
        errors.append("no keyholder response has a superseded attestation (Bob's double vote should)")
    if person_winner not in ("Yes", "No"):
        errors.append(f"no person-weighted winner ({person_winner})")
    if stake_winner != args.expect_stake_winner:
        errors.append(f"stake-weighted winner = {stake_winner}, expected {args.expect_stake_winner}")
    if person_winner == stake_winner:
        errors.append(f"stake-weighted and person-weighted winners are the same ({person_winner}); the demo's point is that they differ")

    if errors:
        print("\nFAIL:", file=sys.stderr)
        for e in errors:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print(f"\nOK: person-weighted result (Yes {py} / No {pn}) DIFFERS from the stake-weighted result "
          f"(winner {stake_winner}: no {ada(stake_counts['No'])} vs yes {ada(stake_counts['Yes'])} ADA, node distribution, "
          f"Yaci Store agrees); Sybil excluded; double votes counted once" +
          ("; regression transactions handled" if args.invalid_tx or args.rogue_tx else "") +
          f"; report_version {REPORT_VERSION} with the SPEC §6.1 registry-entry rule, listed entries pass it" +
          ("; issuer keys of small order refused by issuer_registry" if args.small_order else "") + ".")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
