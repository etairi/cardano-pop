#!/usr/bin/env python3
"""Phase timings of recorded demo runs (the Timing table of demo/README.md).

    phase_times.py demo/output/run-<UTC> [...]

For each run directory it reads transcript.log and steps.tsv and prints the total, the step counts
(expected refusals, unexpected results), the duration of each phase of run-demo.sh, the `vote
prepare` and `relay build` times and the 1-minute load average over the steps. A phase starts at
the transcript timestamp ([HH:MM:SSZ], 1 s resolution) of its first step and ends where the next
phase starts; the devnet start and the cargo build are their steps' own durations; the stake
snapshot wait is the "ready after Ns" line, and the run ends at the header time plus "DONE in Ns".
A phase whose first step a run does not have (the small-order step of runs before it existed) is
left out, and the phase before it ends where the next present phase starts.
"""
import re
import sys
from datetime import datetime, timedelta

PHASES = [  # (name, label of the phase's first step); None = the stake-snapshot wait
    ("fresh devnet start (step)", "devnet.start"),
    ("cargo build --release -p pop-cli (step)", "cli.build"),
    ("setup / onchain build / funder wallet / deploy", "setup"),
    ("issuer registration", "issuer.init"),
    ("small-order Registers refused at build + control", "small_order.wallet.new"),
    ("6 credentials + Mallory refusal", "holder.init.alice"),
    ("wallets, 2 DRep registrations, survey, Info action", "wallet.new.whale"),
    ("2 DRep votes", "drep.vote.whale"),
    ("5 attested votes + Frank + Alice's change + Bob's second key + Sybil", "vote.prepare.alice"),
    ("regression transactions", "regress.rogue_script"),
    ("2 forgeries refused at build", "relay.build.carol_for_attacks"),
    ("wait for the DRep stake snapshot", None),
    ("tally + offline re-run + check + report + stop", "tally"),
]


def report(run_dir: str) -> None:
    log = open(f"{run_dir}/transcript.log").read()
    start = datetime.strptime(re.search(r"^# personhood-gated CIP-179 demo — (\S+)$", log, re.M).group(1),
                              "%Y-%m-%dT%H:%M:%SZ")
    done = re.search(r"^## DONE in (\d+)s", log, re.M)
    if not done:
        print(f"{run_dir}: the run did not finish")
        return
    total = int(done.group(1))
    end = start + timedelta(seconds=total)
    wait_s = int(re.search(r"drep stake distribution ready after (\d+)s", log).group(1))
    first = {}
    for label, hms in re.findall(r"^### (\S+)  \[(\d\d:\d\d:\d\d)Z\]", log, re.M):
        t = datetime.combine(start.date(), datetime.strptime(hms, "%H:%M:%S").time())
        if t < start - timedelta(seconds=5):  # past UTC midnight
            t += timedelta(days=1)
        first.setdefault(label, t)
    steps = [line.rstrip("\n").split("\t") for line in open(f"{run_dir}/steps.tsv")][1:]
    secs = {s[0]: float(s[3]) for s in steps}
    refusals = sum(s[1] == "fail" for s in steps)
    unexpected = sum((s[1] == "ok" and s[2] != "0") or (s[1] == "fail" and s[2] == "0") for s in steps)
    print(f"{run_dir.rstrip('/').rsplit('/', 1)[-1]}: {total} s; {len(steps)} steps, {refusals} expected refusals, "
          f"{unexpected} unexpected")
    phases = [(name, label) for name, label in PHASES if label is None or label in first]
    bounds = [(name, first[label] if label else first["tally"] - timedelta(seconds=wait_s)) for name, label in phases]
    for i, (name, t0) in enumerate(bounds):
        if name.endswith("(step)"):
            value = f"{secs[phases[i][1]]:.1f} s"
        elif phases[i][1] is None:
            value = f"{wait_s} s"
        else:
            t1 = bounds[i + 1][1] if i + 1 < len(bounds) else end
            value = f"{(t1 - t0).total_seconds():.0f} s"
        print(f"  {name:72s} {value}")
    prepare = [float(s[3]) for s in steps if s[1] == "ok" and (s[0].startswith("vote.prepare.") or s[0].endswith(".prepare"))]
    build = [float(s[3]) for s in steps if s[0].startswith("relay.build.") or s[0].endswith(".relay_build")]
    loads = [float(x) for x in re.findall(r"^### \S+  \[[^]]+\]  load (\S+)", log, re.M)]
    print(f"  vote prepare: {len(prepare)} proofs, {min(prepare):.1f}-{max(prepare):.1f} s; "
          f"relay build {min(build):.1f}-{max(build):.1f} s; 1-minute load over the steps {min(loads):.2f}-{max(loads):.2f}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    for d in sys.argv[1:]:
        report(d)
